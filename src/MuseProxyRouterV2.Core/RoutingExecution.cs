using System.Text.Json;

namespace MuseProxyRouterV2.Core;

/// <summary>Offline candidate for sing-box 1.14; not an instruction to enable host TUN.</summary>
public static class SingBoxConfiguration
{
    public static string Generate(Configuration configuration, string componentName = "sing-box.exe", int localPort = 10808,string? runId=null)
    {
        configuration.Validate();
        if(runId is not null&&!Guid.TryParseExact(runId,"N",out _))throw new InvalidDataException("运行实例ID无效。");
        if(localPort is not (10808 or XrayConfiguration.Port))throw new InvalidDataException("候选本地入口端口不受支持。");
        if (Path.GetFileName(componentName) != componentName || !componentName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("执行组件必须是 EXE 文件名。");
        // Sandbox service is not automatically authorized based on its name.
        var selected = configuration.ProcessRules.Where(r => r.Enabled)
            .Select(r => r.ProcessName).ToArray();
        if (selected.Contains("codex-windows-sandbox-service.exe", StringComparer.OrdinalIgnoreCase))
            throw new InvalidDataException("sandbox service 的网络职责尚未审计，不能自动加入候选分流。");
        if (selected.Contains(componentName, StringComparer.OrdinalIgnoreCase))
            throw new InvalidDataException("不能代理执行组件自身。");
        var rules = new List<object>
        {
            new { process_name = new[] { componentName, "xray.exe", "v2rayN.exe", "MuseProxyRouterV2.exe" }, action = "route", outbound = "direct" },
            new { ip_cidr = new[] { "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32" }, action = "route", outbound = "direct" }
        };
        if (configuration.Enabled && selected.Length != 0)
            rules.Add(new { process_name = selected, action = "route", outbound = "local-proxy" });
        return JsonSerializer.Serialize(new
        {
            log = new { disabled = true }, // no domain/query/history collection
            inbounds = new[] { new { type = "tun", tag = "muse-tun", interface_name = runId is null?"MuseV2Candidate":"MuseV2-"+runId, address = new[] { "172.31.255.1/30" }, mtu = 1500, auto_route = true, strict_route = false, stack = "mixed" } },
            outbounds = new object[] { localPort==XrayConfiguration.Port ? (object)new { type = "http", tag = "local-proxy", server = "127.0.0.1", server_port = localPort } : new { type = "socks", tag = "local-proxy", server = "127.0.0.1", server_port = localPort, version = "5" }, new { type = "direct", tag = "direct" } },
            route = new { auto_detect_interface = true, rules, final = "direct" }
        }, new JsonSerializerOptions { WriteIndented = true });
    }
}

public enum RoutingState { Stopped, Blocked, Starting, ActiveUnverified, Stopping, Faulted, RecoveryRequired }
public sealed record RoutingPermission(bool NetworkChangeAuthorized = false, bool AdministratorVerified = false,
    bool ComponentQualified = false, bool ProxyProtocolVerified = false);
public sealed record RoutingSnapshot(RoutingState State, string Detail, long? RealConnections = null);

public interface IRoutingProvider
{
    Task StartAsync(string json, CancellationToken cancellation);
    Task StopAsync(CancellationToken cancellation);
}
public interface IRoutingHealth { bool IsAlive { get; } }

/// <summary>Serializes lifecycle operations. Active is never presented as real proxy verification.</summary>
public sealed class RoutingController(IRoutingProvider provider, int localPort = 10808)
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private RoutingSnapshot snapshot = new(RoutingState.Stopped, "未启动真实分流");
    public RoutingSnapshot Snapshot
    {
        get
        {
            if (snapshot.State == RoutingState.ActiveUnverified && provider is IRoutingHealth health && !health.IsAlive)
                snapshot = new(RoutingState.Faulted, "执行组件已退出；未自动重启；真实流量保护不再保证，需人工清理");
            return snapshot;
        }
        private set => snapshot = value;
    }
    public async Task StartAsync(Configuration configuration, RoutingPermission permission, CancellationToken cancellation = default)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            if (Snapshot.State is RoutingState.ActiveUnverified or RoutingState.Starting) return;
            if (Snapshot.State is RoutingState.RecoveryRequired or RoutingState.Faulted)
                throw new InvalidOperationException("先完成清理，禁止重复启动执行组件。");
            if (!permission.NetworkChangeAuthorized || !permission.AdministratorVerified || !permission.ComponentQualified || !permission.ProxyProtocolVerified)
            {
                Snapshot = new(RoutingState.Blocked, "未获得网络变更授权，或权限、组件资格、代理协议门禁未通过");
                return;
            }
            if (!configuration.Enabled) throw new InvalidOperationException("分流配置未启用。");
            string json = provider is IProcessRoutingProvider processProvider ? processProvider.Generate(configuration) : SingBoxConfiguration.Generate(configuration, localPort:localPort,runId:(provider as SingBoxProvider)?.RunId);
            Snapshot = new(RoutingState.Starting, "执行组件启动中");
            try
            {
                await provider.StartAsync(json, cancellation);
                Snapshot = new(RoutingState.ActiveUnverified, "组件已启动；真实连接、出口和 UDP 覆盖尚未验证");
            }
            catch (Exception error)
            {
                Snapshot = new(RoutingState.Faulted, $"启动失败：{error.GetType().Name}/0x{error.HResult:X8}");
                throw;
            }
        }
        finally { gate.Release(); }
    }
    public async Task StopAsync(CancellationToken cancellation = default)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            if (Snapshot.State is RoutingState.Stopped or RoutingState.Blocked)
            { Snapshot = new(RoutingState.Stopped, "未启动执行组件；无需恢复网络"); return; }
            Snapshot = new(RoutingState.Stopping, "正在停止本工具拥有的执行组件");
            try { await provider.StopAsync(cancellation); Snapshot = new(RoutingState.Stopped, "组件已停止；系统网络恢复仍需独立核验"); }
            catch (Exception error)
            {
                Snapshot = new(RoutingState.RecoveryRequired, $"清理未完成：{error.GetType().Name}/0x{error.HResult:X8}；禁止自动重启");
                throw;
            }
        }
        finally { gate.Release(); }
    }
}

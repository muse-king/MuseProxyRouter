using MuseProxyRouterV2.Core.Capture;

namespace MuseProxyRouterV2.Core;

/// <summary>One explicitly started desktop session. Never adopts another Router or Xray.</summary>
public sealed class DesktopRoutingSession : IAsyncDisposable
{
    private readonly XrayRuntimeSettings settings;
    private readonly DesktopSessionRuntime runtime;
    public DesktopRoutingSession(XrayRuntimeSettings settings,GatewayCatalog? catalog=null) : this(settings,new DesktopSessionRuntime(),catalog) { }
    private readonly GatewayCatalog? catalog;
    public GatewayRuntimePlan? ActiveGateways {get;private set;}
    internal DesktopRoutingSession(XrayRuntimeSettings settings,DesktopSessionRuntime runtime,GatewayCatalog? catalog=null) { this.settings=settings;this.runtime=runtime;this.catalog=catalog; }
    private IDisposable? lease;
    private IXrayCore? core;
    private readonly SemaphoreSlim gate = new(1, 1);
    public Router? Router { get; private set; }
    public string StartStage { get; private set; } = "Idle";
    public CoreState CoreState => core?.State ?? CoreState.Stopped;

    // Reuse the qualified shared-capture scope: exact executable, IPv4 TCP, strict.
    // Disabled and DIRECT rules need no interception and keep the engine default DIRECT.
    public static RouterConfig Validate(RouterConfig input)
    {
        ValidateRules(input);
        if(input.ProxyPort!=DualLineRouting.DesktopLegacyPort)throw new InvalidDataException("Integrated desktop requires its own local Xray endpoint 20828.");
        var selected = new RouterConfig { ProxyHost=input.ProxyHost, ProxyPort=input.ProxyPort,
            GatewayEndpoints=input.GatewayEndpoints,
            CodexDirectPaths=input.Rules.Where(r => r.Enabled && r.Action == RouteAction.DIRECT
                && CodexRuleIdentity.Image(r.Path) != CodexImage.None).Select(r => Path.GetFullPath(r.Path)).ToArray(),
            Rules=input.Rules.Where(r=>r.Enabled && r.Action==RouteAction.PROXY).ToList() };
        SharedCapture.Validate(selected);
        return selected;
    }
    public static void ValidateRules(RouterConfig input)
    {
        input.Validate();
        for(int i=0;i<input.Rules.Count;i++)ValidateRule(input.Rules[i],i+1);
    }
    public static void ValidateRule(Capture.ProcessRule rule,int number=1)
    {
        if(!rule.Enabled || rule.Action!=RouteAction.PROXY)return;
        if(!Path.IsPathFullyQualified(rule.ProcessPath) || !Path.GetFileName(rule.ProcessPath).Equals(rule.ProcessName,StringComparison.OrdinalIgnoreCase))
            throw new RoutingConfigurationException(number,"ProcessPath",$"第 {number} 条代理规则：请选择完整 EXE 路径（Full Path）；仅名称匹配不能启动捕获。");
        if(rule.FailurePolicy!=ProxyFailurePolicy.STRICT_PROXY)
            throw new RoutingConfigurationException(number,"FailurePolicy",$"第 {number} 条代理规则：请选择 STRICT。");
    }
    public async Task StartAsync(RouterConfig input, NetworkDiagnostics diagnostics,
        Action<ConnectionLog> log, CancellationToken token=default)
    {
        await gate.WaitAsync(token);
        try
        {
            if (lease is not null || core is not null || Router is not null)
                throw new InvalidOperationException("Stop this session completely before starting again.");
            StartStage="Configuration";
            var config=Validate(input);
            StartStage="Administrator";
            if (!runtime.IsAdministrator()) throw new UnauthorizedAccessException("Administrator approval is required for capture.");
            StartStage="CredentialsBinding";
            if(catalog is not null){ActiveGateways=GatewayRuntimePlan.Create(catalog,config);config.GatewayEndpoints=ActiveGateways.Endpoints();}
            else if (settings.GatewayBSecretsPath is null) throw new InvalidDataException("Both gateway credentials must be configured.");
            if(ActiveGateways is not null)config.UdpGateways=ActiveGateways.Lines.Where(l=>l.Credential is not null).ToDictionary(l=>l.Entry.Line,l=>new UdpGateway(System.Net.IPAddress.Parse(l.Entry.Address),l.Entry.Port,l.Credential!));
            // Acquire before launching any child or opening capture; old session is untouched on conflict.
            StartStage="CaptureLease";
            lease=runtime.AcquireLease();
            try
            {
                StartStage="WinDivertQualification";
                runtime.PrepareDriver();
                if (!runtime.DriverReady()) throw new InvalidOperationException("Verified existing WinDivert driver is not ready; no driver was installed or changed.");
                StartStage="OwnerJob";
                runtime.PrepareOwner();
                StartStage="XrayStart";
                core=runtime.CreateCore(settings with {RuntimePlan=ActiveGateways});
                await core.StartAsync(token);
                if(core is XrayManager managed)config.ControlProcesses=[managed.CaptureControlIdentity()];
                StartStage="WinDivertCapture";
                using var authority=CaptureAuthorization.Enter(()=>lease is not null && core.State==CoreState.LocalReady && runtime.DriverReady());
                Router=runtime.CreateCapture(config,diagnostics,log);
                await Router.StartAsync(token);
                StartStage="Running";
            }
            catch (Exception startup) { if(StartStage=="XrayStart" && core is not null)StartStage=core.StartStage; try { await StopOwnedAsync(); } catch (Exception cleanup) { throw new AggregateException("Startup and cleanup failed",startup,cleanup); } throw; }
        }
        finally { gate.Release(); }
    }
    private async Task StopOwnedAsync()
    {
        // Keep ownership if cleanup fails. Never release the global lease with an unclosed capture.
        if (Router is not null) { await Router.DisposeAsync(); Router=null; }
        if (core is not null) { await core.StopAsync(); core=null; }
        lease?.Dispose(); lease=null;
    }
    public async ValueTask DisposeAsync()
    {
        await gate.WaitAsync();
        try { await StopOwnedAsync(); } finally { gate.Release(); }
    }
}

// Internal fixture seam: desktop callers cannot substitute qualification or ownership checks.
internal sealed class DesktopSessionRuntime
{
    public Func<bool> IsAdministrator { get; init; } = ()=>Router.IsAdministrator;
    public Func<IDisposable> AcquireLease { get; init; } = ()=>new CaptureLease();
    public Func<bool> DriverReady { get; init; } = ExistingCaptureDriver.Ready;
    public Action PrepareDriver { get; init; } = ExistingCaptureDriver.EnsureStarted;
    public Action PrepareOwner { get; init; } = ManagedProcessLifetime.EnsureOwnerJob;
    public Func<XrayRuntimeSettings,IXrayCore> CreateCore { get; init; } = s=>new XrayManager(new(s.ExePath,s.Sha256),s.SecretsPath,s.GatewayBSecretsPath,DualLineRouting.DesktopLegacyPort,s.RuntimePlan);
    public Func<RouterConfig,NetworkDiagnostics,Action<ConnectionLog>,Router> CreateCapture { get; init; } = SharedCapture.Create;
}

public sealed class RoutingConfigurationException(int ruleNumber,string field,string guidance):IOException(guidance)
{
    public int RuleNumber {get;}=ruleNumber;
    public string Field {get;}=field;
    public string Guidance {get;}=guidance;
}

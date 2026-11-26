using System.Text.Json;
using Capture = MuseProxyRouterV2.Core.Capture;

namespace MuseProxyRouterV2.Core;

public static class CaptureConfiguration
{
    public static Capture.RouterConfig Convert(Configuration source)
    {
        source.Validate();
        if(source.ProcessRules.Any(r=>r.Enabled&&r.ProcessName.Equals("codex-windows-sandbox-service.exe",StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("sandbox service 网络职责尚未核验，不能自动接管。");
        var result=new Capture.RouterConfig {ProxyHost="127.0.0.1",ProxyPort=XrayConfiguration.Port,Rules=[]};
        foreach(var r in source.ProcessRules)
            result.Rules.Add(new Capture.ProcessRule {ProcessName=r.ProcessName,Enabled=source.Enabled&&r.Enabled,
                Action=Capture.RouteAction.PROXY,Line=r.Line,FailurePolicy=Capture.ProxyFailurePolicy.STRICT_PROXY});
        result.Validate();return result;
    }
}

public interface IProcessRoutingProvider : IRoutingProvider
{
    string Generate(Configuration configuration);
    void Preflight();
}

/// <summary>Default IPv4 TCP adapter. No TUN, DNS or route changes. Live entry is intentionally locked.</summary>
public sealed class WinDivertProvider(RoutingPermission? permission=null,string? diagnosticsDirectory=null) : IProcessRoutingProvider, IRoutingHealth
{
    private readonly SemaphoreSlim gate=new(1,1);
    private Capture.Router? router;
    private GuardProof? recovery;
    private Capture.NetworkDiagnostics? diagnostics;
    private CaptureLease? lease;
    private CancellationTokenSource? healthStop;
    private Task? healthTask;
    public string? LastFault {get;private set;}
    public bool IsAlive=>router?.Running==true;
    public string Generate(Configuration configuration)=>JsonSerializer.Serialize(CaptureConfiguration.Convert(configuration));
    internal void BindRecovery(GuardProof proof)=>recovery=proof;
    private bool RecoveryAlive()
    {
        if(recovery is not {Ready:true,IdentityVerified:true,RecoveryPrivilegeVerified:true,Mode:"AUTHORIZED_LIVE"}||recovery.WorkerPid<=0||
            recovery.Deadline is null||DateTimeOffset.UtcNow>=recovery.Deadline||recovery.OwnedRequestPath is null)return false;
        var request=OwnedWindowsSession.Load(recovery.OwnedRequestPath);
        if(!request.ProcessOnly||request.RunId!=recovery.RunId)return false;
        using var worker=System.Diagnostics.Process.GetProcessById(recovery.WorkerPid);
        return !worker.HasExited&&worker.StartTime.ToUniversalTime().Ticks==recovery.WorkerStartUtcTicks;
    }
    private bool Qualified()=>permission is {NetworkChangeAuthorized:true,AdministratorVerified:true,ComponentQualified:true,ProxyProtocolVerified:true}&&RecoveryAlive()&&ExistingCaptureDriver.Ready();
    public void Preflight()
    {using var scope=Capture.CaptureAuthorization.Enter(Qualified);Capture.CaptureAuthorization.Demand();}
    public async Task StartAsync(string json,CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            if(IsAlive)return;
            if(router is not null||lease is not null)throw new InvalidOperationException("先清理上一代捕获资源。");
            Preflight();
            var config=JsonSerializer.Deserialize<Capture.RouterConfig>(json)??throw new InvalidDataException("捕获配置为空。");
            config.Validate();
            try {
                lease=new CaptureLease();
                diagnostics=new Capture.NetworkDiagnostics(new(diagnosticsDirectory??Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"MuseProxyRouterV2","Diagnostics",Guid.NewGuid().ToString("N"))));
                router=new Capture.Router(config,_=>{},diagnostics:diagnostics);
                using var authorization=Capture.CaptureAuthorization.Enter(Qualified);await router.StartAsync(cancellation);
                LastFault=null;healthStop=new();healthTask=MonitorAsync(router,healthStop.Token);
            }
            catch {
                if(router is not null){await router.DisposeAsync();router=null;}
                if(diagnostics is not null){await diagnostics.DisposeAsync();diagnostics=null;}
                lease?.Dispose();lease=null;throw;
            }
        }
        finally{gate.Release();}
    }
    public async Task StopAsync(CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try {await CleanupAsync();}
        finally{gate.Release();}
    }
    private async Task CleanupAsync()
    {healthStop?.Cancel();if(router is not null){await router.DisposeAsync();router=null;}if(diagnostics is not null){await diagnostics.DisposeAsync();diagnostics=null;}lease?.Dispose();lease=null;healthStop?.Dispose();healthStop=null;}
    private async Task CleanupGeneration(Capture.Router expected)
    {await gate.WaitAsync();try{if(ReferenceEquals(router,expected))await CleanupAsync();}finally{gate.Release();}}
    private async Task MonitorAsync(Capture.Router expected,CancellationToken token)
    {
        try
        {
            while(true)
            {
                await Task.Delay(250,token);
                token.ThrowIfCancellationRequested();if(!ReferenceEquals(router,expected))return;
                if(router?.Running==true&&RecoveryAlive())continue;
                LastFault="CAPTURE_OR_INDEPENDENT_RECOVERY_UNAVAILABLE";
                await CleanupGeneration(expected);return;
            }
        }
        catch(OperationCanceledException)when(token.IsCancellationRequested){}
        catch(Exception error)
        {
            LastFault=error.GetType().Name+"/0x"+error.HResult.ToString("X8");
            try{await CleanupGeneration(expected);}catch(Exception cleanup){LastFault+="; CLEANUP_FAILED "+cleanup.GetType().Name;}
        }
    }
}

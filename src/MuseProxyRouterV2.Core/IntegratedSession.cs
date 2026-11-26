namespace MuseProxyRouterV2.Core;

/// <summary>Xray first, TUN last; reverse shutdown. No automatic restart or implicit authorization.</summary>
public sealed class IntegratedSession(IXrayCore xray, IRoutingProvider provider)
{
    private readonly SemaphoreSlim gate=new(1,1);
    public RoutingController Routing {get;}=new(provider,XrayConfiguration.Port);
    public bool IsHealthy=>xray.State==CoreState.LocalReady&&Routing.Snapshot.State==RoutingState.ActiveUnverified;
    internal void BindOwnedRecovery(string path){if(xray is XrayManager manager)manager.BindOwnedRecovery(path);else throw new InvalidDataException("真实生命周期缺少自有Xray管理器。");}
    public async Task StartRoutingAsync(Configuration config,RoutingPermission permission,CancellationToken token=default)
    {
        await gate.WaitAsync(token);
        try
        {
            if(!permission.NetworkChangeAuthorized||!permission.AdministratorVerified||!permission.ComponentQualified||!permission.ProxyProtocolVerified)
            {await Routing.StartAsync(config,permission,token);return;}
            config.Validate();
            if(config.ProcessRules.Any(r=>r.Enabled&&r.Line!=GatewayLine.Legacy) && xray is not XrayManager {DualLineEnabled:true})
                throw new InvalidDataException("A/B rules require the dual-line Xray runtime and independent credentials.");
            if(provider is IProcessRoutingProvider processProvider)processProvider.Preflight();
            await xray.StartAsync(token);
            try{await Routing.StartAsync(config,permission,token);}
            catch(Exception original)
            {
                // Keep transport available until routing teardown has succeeded.
                try{await Routing.StopAsync();await xray.StopAsync();}
                catch(Exception cleanup){throw new AggregateException(original,cleanup);}
                throw;
            }
        }
        finally{gate.Release();}
    }
    public async Task StopAsync()
    {
        await gate.WaitAsync();try{await Routing.StopAsync();await xray.StopAsync();}finally{gate.Release();}
    }
}

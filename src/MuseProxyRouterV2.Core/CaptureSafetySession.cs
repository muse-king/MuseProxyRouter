namespace MuseProxyRouterV2.Core;

/// <summary>Independent V2 recovery is retained, but WinDivert owns no routes, DNS or TUN.</summary>
public sealed class CaptureSafetySession(IntegratedSession session,Configuration configuration,RoutingPermission permission,WinDivertProvider provider):ISafetySession
{
    public bool IsSimulation=>false;
    public bool IsHealthy=>session.IsHealthy;
    public void RecoveryReady(GuardProof proof,SafetyInputs inputs)
    {
        if(!proof.Ready||!proof.IdentityVerified||!proof.RecoveryPrivilegeVerified||proof.OwnedRequestPath is null)
            throw new UnauthorizedAccessException("独立恢复尚未就绪。");
        var request=OwnedWindowsSession.Load(proof.OwnedRequestPath);
        if(!request.ProcessOnly||request.RunId!=proof.RunId)throw new InvalidDataException("捕获恢复必须是仅进程模式。");
        session.BindOwnedRecovery(proof.OwnedRequestPath);
        provider.BindRecovery(proof);
    }
    public Task Start(CancellationToken token)=>session.StartRoutingAsync(configuration,permission,token);
    public Task Stop(CancellationToken token)=>session.StopAsync();
}

public static class CaptureSafetyFactory
{
    public static PreparedRoutingLifecycle Create(XrayManager xray,ComponentIdentity recovery,Configuration configuration,
        RoutingPermission permission,string directory,bool ownerAuthorized=false)
    {
        var provider=new WinDivertProvider(permission,Path.Combine(directory,"diagnostics"));
        var session=new CaptureSafetySession(new IntegratedSession(xray,provider),configuration,permission,provider);
        return new(session,new ScheduledRecoveryGuard(recovery,Path.Combine(directory,"guard"),ownerAuthorized,processOnly:true),Path.Combine(directory,"journal"));
    }
}

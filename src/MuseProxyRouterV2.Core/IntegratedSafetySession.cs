namespace MuseProxyRouterV2.Core;
/// <summary>Existing V2/Xray/sing-box lifecycle is reachable only behind the independent guard.</summary>
public sealed class IntegratedSafetySession(IntegratedSession session,Configuration configuration,RoutingPermission permission,SingBoxProvider provider):ISafetySession
{
    public bool IsSimulation=>false;
    public bool IsHealthy=>session.IsHealthy;
    public void RecoveryReady(GuardProof proof,SafetyInputs inputs)
    {provider.BindRecovery(proof,inputs);session.BindOwnedRecovery(proof.OwnedRequestPath??throw new InvalidDataException());}
    public Task Start(CancellationToken token)=>session.StartRoutingAsync(configuration,permission,token);
    public Task Stop(CancellationToken token)=>session.StopAsync();
}
public static class V2SafetyFactory
{
    public static SafetyInputs InspectCurrentWindows()
    {
        bool admin=OperatingSystem.IsWindows()&&new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        // Existence/signature alone is not proof of actual execution or recovery privileges.
        return new(false,false,admin,false,false,false);
    }
    public static PreparedRoutingLifecycle Create(XrayManager xray,ComponentIdentity singBox,ComponentIdentity recovery,
        Configuration configuration,RoutingPermission permission,string directory,bool liveRecoveryAuthorized=false)
    {
        var provider=new SingBoxProvider(singBox,Path.Combine(directory,"routing"));
        var session=new IntegratedSafetySession(new IntegratedSession(xray,provider),configuration,permission,provider);
        return new(session,new ScheduledRecoveryGuard(recovery,Path.Combine(directory,"guard"),liveRecoveryAuthorized),Path.Combine(directory,"journal"));
    }
}

using System.ComponentModel;

namespace MuseProxyRouterV2.Core.Capture;

internal sealed record VerifiedProcessIdentity(int Pid,long CreationTime,string Path)
{
    public string Process => System.IO.Path.GetFileName(Path);
    public bool Valid => Pid>0 && CreationTime>0 && System.IO.Path.IsPathFullyQualified(Path) && Process.EndsWith(".exe",StringComparison.OrdinalIgnoreCase);
    public bool Same(VerifiedProcessIdentity other) => Pid==other.Pid && CreationTime==other.CreationTime && string.Equals(Path,other.Path,StringComparison.OrdinalIgnoreCase);
}

// No PID/name cache. Unknown is a distinct rejection, never Default Direct.
internal static class ProcessRouting
{
    internal static FlowRoute Resolve(FlowKey key,uint sequence,Func<FlowKey,VerifiedProcessIdentity> identify,
        Func<VerifiedProcessIdentity,RouteDecision> match,IReadOnlyList<VerifiedProcessIdentity> controls,Action<Exception,int>? failed=null)
    {
        for(var attempt=1;attempt<=3;attempt++) {
            try {
                var who=identify(key);
                if(!who.Valid)throw new InvalidOperationException("Incomplete process identity");
                var control=controls.Any(c=>c.Same(who))||InstalledControl(who.Path);
                var decision=control?new RouteDecision(RouteAction.DIRECT,"VERIFIED_CONTROL_DIRECT"):match(who);
                var classification=decision.Blocked?decision.Rule:decision.Action==RouteAction.PROXY?"STRICT_PROXY":control?"VERIFIED_CONTROL_DIRECT":
                    decision.Rule=="KNOWN_UNCONFIGURED_DIRECT"?"KNOWN_UNCONFIGURED_DIRECT":"KNOWN_CONFIGURED_DIRECT";
                return new(key,decision.Action,classification,who.Process,who.Pid,sequence,false) {
                    OwnerCreationTime=who.CreationTime,OwnerPath=who.Path,Line=decision.Line,Blocked=decision.Blocked,
                    FailurePolicy=ProxyFailurePolicy.STRICT_PROXY
                };
            } catch(Exception error) when(error is Win32Exception or InvalidOperationException or ArgumentException or IOException or UnauthorizedAccessException) {
                failed?.Invoke(error,attempt);
                if(attempt<3)Thread.Sleep(2); // bounded retries; OS calls are synchronous, not a latency guarantee.
            }
        }
        return new(key,RouteAction.PROXY,"UNKNOWN_REJECTED","unknown",0,sequence,false) {Blocked=true,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY};
    }
    private static bool InstalledControl(string path)
    {
        // Exact installed executable paths plus verified PID/birth/image identity;
        // never an executable-name or destination-subnet exemption.
        var candidates=new[] {
            System.IO.Path.Combine(Environment.SystemDirectory,"svchost.exe"),
            System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"Veee","Veee.exe"),
            System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),"Veee","Veee.exe")
        };
        return candidates.Any(p=>System.IO.Path.IsPathFullyQualified(p)&&string.Equals(p,path,StringComparison.OrdinalIgnoreCase));
    }
}

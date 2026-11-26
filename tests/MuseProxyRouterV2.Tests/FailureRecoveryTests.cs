using System.Text.Json;
using MuseProxyRouterV2.Core;
static class FailureRecoveryTests
{
    public static void Run(Action<string,Action> test,Action<bool> check,string root)
    {
        FailureRecovery Supervisor(Actions a)=>new(a,new RecoveryEvidence(Path.Combine(root,Guid.NewGuid()+".jsonl")));
        test("Xray one restart with actual-health hook",()=>{var a=new Actions{Healthy=true};var s=Supervisor(a);var r=s.Handle(ComponentFault.XrayExited).GetAwaiter().GetResult();check(r.Status=="PASS"&&a.Restarts==1&&!r.NetworkRestored);});
        test("Xray restart budget is once per supervisor",()=>{var a=new Actions{Healthy=true};var s=Supervisor(a);s.Handle(ComponentFault.XrayExited).GetAwaiter().GetResult();var r=s.Handle(ComponentFault.XrayExited).GetAwaiter().GetResult();check(a.Restarts==1&&r.NetworkRestored);});
        test("unknown Xray identity never restarted",()=>{var a=new Actions{Identity=false};Supervisor(a).Handle(ComponentFault.XrayExited).GetAwaiter().GetResult();check(a.Restarts==0);});
        test("upstream bounded retry without core restart",()=>{var a=new Actions();var r=Supervisor(a).Handle(ComponentFault.UpstreamUnavailable).GetAwaiter().GetResult();check(a.Probes==3&&a.Delays.SequenceEqual(new[]{1,2,4})&&a.Restarts==0&&r.NetworkRestored);});
        test("upstream recovery resumes without network mutation",()=>{var a=new Actions{Healthy=true};var r=Supervisor(a).Handle(ComponentFault.UpstreamUnavailable).GetAwaiter().GetResult();check(a.Stops==0&&a.Restarts==0&&r.Status=="PASS");});
        foreach(var fault in new[]{ComponentFault.SingBoxExited,ComponentFault.ManagerExited})test("safe-exit mock "+fault,()=>{var a=new Actions();var r=Supervisor(a).Handle(fault).GetAwaiter().GetResult();check(r.NetworkRestored&&a.Order.SequenceEqual(new[]{"stop","rollback","verify"}));});
        test("recovery-worker missing blocks enable",()=>{var a=new Actions{Ready=false};var s=Supervisor(a);check(!s.CanEnableRouting&&s.Handle(ComponentFault.RecoveryWorkerUnavailable).GetAwaiter().GetResult().Status=="BLOCKED");});
        test("rollback failure not false success",()=>{var a=new Actions{RollbackOk=false};var r=Supervisor(a).Handle(ComponentFault.ManagerExited).GetAwaiter().GetResult();check(r.Status=="PARTIAL"&&!r.NetworkRestored);});
        test("postcondition failure not false success",()=>{var a=new Actions{VerifyOk=false};check(Supervisor(a).Handle(ComponentFault.ManagerExited).GetAwaiter().GetResult().Status=="PARTIAL");});
        test("permission failure leaves recovery required",()=>{var a=new Actions{FailStop=true};check(Supervisor(a).Handle(ComponentFault.SingBoxExited).GetAwaiter().GetResult().Status=="PARTIAL");});
        string run=Guid.NewGuid().ToString("N");var claim=new WindowsResourceClaim(run,"Route:fixture",Guid.NewGuid(),42,"MuseV2-"+run,"SWD\\WINTUN\\fixture","0.0.0.0/1","0.0.0.0");
        var after=new NetworkResource("Route","fixture","{\"Metric\":1}");var change=new NetworkChange(null,after,true);
        test("route real backend is disabled by default",()=>{var exec=new Commands(after,null);var store=new WindowsResourceStore(run,new Dictionary<string,WindowsResourceClaim>{{claim.Key,claim}},exec);bool fail=false;try{store.Undo(change);}catch(UnauthorizedAccessException){fail=true;}check(fail&&exec.Calls==0);});
        test("route inverse command is narrowly selected",()=>{var command=WindowsRecoveryPlan.Build(claim,change);check(command.Contains("-InterfaceIndex 42")&&command.Contains("NextHop")&&command.Contains("ActiveStore")&&command.Contains("$r[0] | Remove-NetRoute")&&!command.Contains("Restart"));});
        test("real backend postcondition through fake executor",()=>{var exec=new Commands(after,null);var store=new WindowsResourceStore(run,new Dictionary<string,WindowsResourceClaim>{{claim.Key,claim}},exec,true);store.Undo(change);check(exec.Calls==1&&store.Read(after.Key) is null);});
        test("foreign modification blocks backend command",()=>{var exec=new Commands(after with{Value="foreign"},null);var store=new WindowsResourceStore(run,new Dictionary<string,WindowsResourceClaim>{{claim.Key,claim}},exec,true);bool fail=false;try{store.Undo(change);}catch(InvalidDataException){fail=true;}check(fail&&exec.Calls==0);});
        test("DNS auto mode restore is IPv4-only scoped",()=>{var dns=new NetworkChange(new("Dns","fixture","{\"Mode\":\"Automatic\",\"Servers\":[]}"),new("Dns","fixture","test"),true);var script=WindowsRecoveryPlan.Build(claim with{Key=dns.After.Key},dns);check(script.Contains("-AddressFamily IPv4")&&script.Contains("ResetServerAddresses"));});
        test("DNS static mode restores explicit values",()=>{var dns=new NetworkChange(new("Dns","fixture","{\"Mode\":\"Static\",\"Servers\":[\"192.0.2.53\"]}"),new("Dns","fixture","test"),true);check(WindowsRecoveryPlan.Build(claim with{Key=dns.After.Key},dns).Contains("192.0.2.53"));});
        test("unknown DNS mode blocked",()=>{bool fail=false;try{WindowsRecoveryPlan.Build(claim with{Key="Dns:fixture"},new(new("Dns","fixture","{\"Mode\":\"UNKNOWN\"}"),new("Dns","fixture","test"),true));}catch(InvalidDataException){fail=true;}check(fail);});
        test("TUN removal targets exact owned PnP instance",()=>{var script=WindowsRecoveryPlan.Build(claim with{Key="Tun:fixture"},new(null,new("Tun","fixture","test"),true));check(script.Contains("/remove-device")&&script.Contains(claim.PnpInstanceId)&&!script.Contains("/delete-driver"));});
        test("GUID normalization and resource binding enforced",()=>{check(WindowsRecoveryPlan.Build(claim,change).Contains("[guid]$_.InterfaceGuid"));bool fail=false;try{WindowsRecoveryPlan.Build(claim with{Key="Route:foreign"},change);}catch(InvalidDataException){fail=true;}check(fail);});
        test("existing or foreign TUN not removed",()=>{bool fail=false;try{WindowsRecoveryPlan.Build(claim with{Key="Tun:fixture",InterfaceName="foreign"},new(null,new("Tun","fixture","test"),true));}catch(InvalidDataException){fail=true;}check(fail);});
        test("durable manifest and checkpoints",()=>{var journal=new RecoveryJournal(Path.Combine(root,"journal"));var m=new RecoveryManifest(run,60,[],[change]);var hash=journal.SaveManifest(m);check(journal.LoadManifest(hash).RunId==run);journal.Checkpoint(after.Key,"Applying");journal.Checkpoint(after.Key,"Verified");check(File.ReadAllLines(Path.Combine(root,"journal","progress.jsonl")).Length==2);});
        test("manifest corruption rejected",()=>{var path=Path.Combine(root,"tamper");var journal=new RecoveryJournal(path);var hash=journal.SaveManifest(new(run,60,[],[change]));File.AppendAllText(Path.Combine(path,"manifest.json")," ");bool fail=false;try{journal.LoadManifest(hash);}catch(InvalidDataException){fail=true;}check(fail);});
        test("interrupted rollback resumes from observed state",()=>{var dns=new NetworkResource("Dns","fixture","old");var changed=dns with{Value="new"};var m=new RecoveryManifest(run,60,[dns],[new(dns,changed,true),change]);var store=new SimulationResourceStore([changed,after]){FailUndoKey=changed.Key};var journal=new RecoveryJournal(Path.Combine(root,"resume"));journal.SaveManifest(m);check(NetworkRollback.Execute(m,store,journal.Checkpoint).Status=="PARTIAL");store.FailUndoKey=null;check(NetworkRollback.Execute(m,store,journal.Checkpoint).Status=="PASS");});
    }
    private sealed class Commands(NetworkResource? current,NetworkResource? before):IWindowsRecoveryCommands
    {public int Calls;public NetworkResource? Read(WindowsResourceClaim c,string kind)=>current;public void Execute(string command){Calls++;current=before;}}
    private sealed class Actions:IFailureRecoveryActions
    {
        public bool Ready=true,Identity=true,Healthy,RollbackOk=true,VerifyOk=true,FailStop;public int Restarts,Stops,Probes;public List<int> Delays=new();public List<string> Order=new();
        public bool IndependentRecoveryReady=>Ready;public bool OwnedXrayIdentityConfirmed=>Identity;
        public Task RestartOwnedXray(CancellationToken t){Restarts++;return Task.CompletedTask;}
        public Task<bool> ActualProxyHealthy(CancellationToken t){Probes++;return Task.FromResult(Healthy);}
        public Task StopOwnedRouting(CancellationToken t){Stops++;Order.Add("stop");if(FailStop)throw new UnauthorizedAccessException();return Task.CompletedTask;}
        public Task<bool> IndependentRollback(CancellationToken t){Order.Add("rollback");return Task.FromResult(RollbackOk);}
        public Task<bool> VerifyBaseline(CancellationToken t){Order.Add("verify");return Task.FromResult(VerifyOk);}
        public Task Delay(TimeSpan d,CancellationToken t){Delays.Add((int)d.TotalSeconds);return Task.CompletedTask;}
    }
}

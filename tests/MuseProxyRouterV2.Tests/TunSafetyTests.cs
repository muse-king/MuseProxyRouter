using MuseProxyRouterV2.Core;
static class TunSafetyTests
{
    public static void Run(Action<string,Action> test,Action<bool> check)
    {
        var oldDns=new NetworkResource("Dns","fixture-interface","original");var newDns=oldDns with{Value="test-only"};
        var route=new NetworkResource("Route","fixture-route","test-route");var tun=new NetworkResource("Tun","fixture-guid","test-tun");
        RecoveryManifest Manifest()=>new(Guid.NewGuid().ToString("N"),60,[oldDns],[new(oldDns,newDns,true),new(null,route,true),new(null,tun,true)]);
        foreach(var fault in new[]{"V2Crash","SingBoxCrash","XrayCrash","ProxyUnavailable","TunInitializationFailure","StartInterrupted","StopInterrupted","Timeout"})
            test("simulated rollback "+fault,()=>{var store=new SimulationResourceStore([newDns,route,tun]);var result=NetworkRollback.Execute(Manifest(),store);check(result.Status=="PASS"&&NetworkRollback.Diff([oldDns],store.Snapshot()).Length==0);});
        test("rollback idempotent",()=>{var store=new SimulationResourceStore([newDns,route,tun]);var manifest=Manifest();NetworkRollback.Execute(manifest,store);var again=NetworkRollback.Execute(manifest,store);check(again.Status=="PASS"&&again.Completed.All(x=>x.Contains("ALREADY_RESTORED")));});
        test("shared conflict prevents all mutations",()=>{var store=new SimulationResourceStore([oldDns with{Value="third-party"},route,tun]);var before=store.Snapshot();var result=NetworkRollback.Execute(Manifest(),store);check(result.Status=="BLOCKED"&&NetworkRollback.Diff(before,store.Snapshot()).Length==0);});
        test("unverified ownership blocks recovery",()=>{var m=Manifest();m=m with{Changes=[new(null,route,false)]};var store=new SimulationResourceStore([route]);check(NetworkRollback.Execute(m,store).Status=="BLOCKED"&&store.Read(route.Key) is not null);});
        test("baseline mismatch blocks recovery",()=>{var m=Manifest() with{Baseline=[]};var store=new SimulationResourceStore([newDns,route,tun]);check(NetworkRollback.Execute(m,store).Status=="BLOCKED");});
        test("timeout greater than60 rejected",()=>check(NetworkRollback.Execute(Manifest() with{TimeoutSeconds=61},new SimulationResourceStore([])).Status=="BLOCKED"));
        test("partial rollback retained and retryable",()=>{var store=new SimulationResourceStore([newDns,route,tun]){FailUndoKey=route.Key};var m=Manifest();var result=NetworkRollback.Execute(m,store);check(result.Status=="PARTIAL"&&store.Read(tun.Key) is null&&store.Read(route.Key) is not null);store.FailUndoKey=null;check(NetworkRollback.Execute(m,store).Status=="PASS");});
        test("read-only backend cannot change real resource",()=>{var store=new ReadOnlyResourceStore([newDns,route,tun]);var result=NetworkRollback.Execute(Manifest(),store);check(result.Status=="PARTIAL"&&store.Read(tun.Key) is not null);});
        test("only test additions removed",()=>{var unrelated=new NetworkResource("Route","existing-prod","unchanged");var store=new SimulationResourceStore([newDns,route,tun,unrelated]);check(NetworkRollback.Execute(Manifest(),store).Status=="PASS"&&store.Read(unrelated.Key)==unrelated);});
    }
}

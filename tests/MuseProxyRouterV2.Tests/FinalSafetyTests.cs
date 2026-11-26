using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using MuseProxyRouterV2.Core;
static class FinalSafetyTests
{
    public static void Run(Action<string,Action> test,Action<bool> check,string root)
    {
        RecoveryManifest Manifest()=>new(Guid.NewGuid().ToString("N"),5,[],[]);
        test("live lifecycle lacks approval -> no task/core",()=>{var g=new Guard();var s=new Session{IsSimulation=false};var c=new PreparedRoutingLifecycle(s,g,Path.Combine(root,"gate1"));check(!c.Begin(new(false,ExecutionQualified:true),Manifest(),[]).GetAwaiter().GetResult()&&g.Arms==0&&s.Starts==0);});
        test("simulation lifecycle arms guard before session",()=>{var order=new List<string>();var g=new Guard{Order=order};var s=new Session{Order=order};var c=new PreparedRoutingLifecycle(s,g,Path.Combine(root,"gate2"));check(c.Begin(new(true,ExecutionQualified:true),Manifest(),[]).GetAwaiter().GetResult());check(order.SequenceEqual(new[]{"arm","start"}));check(c.Finish().GetAwaiter().GetResult().Status=="PASS"&&g.Removes==1);});
        foreach(string fault in new[]{"CodeIntegrity","Permission","Registration"})test("guard failure blocks startup "+fault,()=>{var g=new Guard{Fail=true};var s=new Session();var c=new PreparedRoutingLifecycle(s,g,Path.Combine(root,fault));try{c.Begin(new(true,ExecutionQualified:true),Manifest(),[]).GetAwaiter().GetResult();}catch(IOException){}check(s.Starts==0&&c.Status=="Blocked");});
        test("simulation proof cannot authorize live mode",()=>{var g=new Guard();var s=new Session{IsSimulation=false};var c=new PreparedRoutingLifecycle(s,g,Path.Combine(root,"live"));check(!c.Begin(new(false,true,true,true,true,true),Manifest(),[]).GetAwaiter().GetResult()&&s.Starts==0);});
        test("failed start keeps recovery armed then cleans",()=>{var g=new Guard();var s=new Session{FailStart=true};var c=new PreparedRoutingLifecycle(s,g,Path.Combine(root,"start"));try{c.Begin(new(true,ExecutionQualified:true),Manifest(),[]).GetAwaiter().GetResult();}catch(IOException){}check(g.Removes==0&&c.Status=="RecoveryRequired");check(c.Finish().GetAwaiter().GetResult().Status=="PASS"&&s.Stops==1);});
        test("recovery binding failure retains guard and reports fault",()=>{var g=new Guard();var s=new Session{FailBind=true};var c=new PreparedRoutingLifecycle(s,g,Path.Combine(root,"bind-failure"));try{c.Begin(new(true,ExecutionQualified:true),Manifest(),[]).GetAwaiter().GetResult();}catch(IOException){}check(c.Status=="RecoveryRequired"&&s.Starts==0&&g.Removes==0);check(c.Finish().GetAwaiter().GetResult().Status=="PASS");});
        test("failed verification retains task and blocks reuse",()=>{var g=new Guard{Result="PARTIAL"};var c=new PreparedRoutingLifecycle(new Session(),g,Path.Combine(root,"partial"));c.Begin(new(true,ExecutionQualified:true),Manifest(),[]).GetAwaiter().GetResult();check(c.Finish().GetAwaiter().GetResult().Status=="PARTIAL"&&g.Removes==0&&c.Status=="RecoveryRequired");});
        test("unknown creation intent blocks complete ledger",()=>{var l=new OwnedResourceLedger("run",Path.Combine(root,"intent.jsonl"));l.Before("Tun","pending",null);bool fail=false;try{l.Manifest();}catch(InvalidDataException){fail=true;}check(fail);});
        test("actual identity connects ledger to rollback",()=>{string run=Guid.NewGuid().ToString("N");var l=new OwnedResourceLedger(run,Path.Combine(root,"observed.jsonl"));l.Before("Tun","owned",null);var value=new NetworkResource("Tun","owned","fixture");l.After(value,new(run,value.Key,Guid.NewGuid(),42,"MuseV2-"+run,"SWD\\fixture"));var store=new SimulationResourceStore([value]);check(NetworkRollback.Execute(l.Manifest(),store).Status=="PASS");});
        test("foreign observed resource rejected",()=>{var l=new OwnedResourceLedger("run",Path.Combine(root,"foreign.jsonl"));l.Before("Tun","owned",null);bool fail=false;try{l.After(new("Tun","owned","fixture"),new("foreign","Tun:owned",Guid.NewGuid(),42,"other","SWD\\fixture"));}catch(InvalidDataException){fail=true;}check(fail);});
        test("native TUN entry rejects missing recovery lease",()=>{var provider=new SingBoxProvider(new(Path.Combine(root,"never-start.exe"),"invalid"),Path.Combine(root,"denied-tun"));var c=Configuration.Default();c.Enabled=true;bool denied=false;try{provider.StartAsync(SingBoxConfiguration.Generate(c),default).GetAwaiter().GetResult();}catch(UnauthorizedAccessException){denied=true;}check(denied&&!provider.IsAlive);});
        test("read-only Windows permission probe never grants routing",()=>{var probe=V2SafetyFactory.InspectCurrentWindows();check(!probe.OwnerNetworkAuthorized&&!probe.BackendQualified&&!probe.RecoveryPrivilegeVerified);});
        test("TUN candidate name bound to recovery run",()=>{string run=Guid.NewGuid().ToString("N");using var doc=JsonDocument.Parse(SingBoxConfiguration.Generate(Configuration.Default(),runId:run));check(doc.RootElement.GetProperty("inbounds")[0].GetProperty("interface_name").GetString()=="MuseV2-"+run);});
    }
    public static async Task<int> Native(string recoveryExe,string report,bool crash=false,int timeoutSeconds=3)
    {
        string directory=report+".session-"+Guid.NewGuid().ToString("N");Directory.CreateDirectory(directory);string run=Guid.NewGuid().ToString("N");
        var resource=new NetworkResource("Route","fixture-only","not-a-Windows-route");var manifest=new RecoveryManifest(run,timeoutSeconds,[],[new(null,resource,true)]);
        var identity=new ComponentIdentity(Path.GetFullPath(recoveryExe),Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(recoveryExe))));
        var guard=new ScheduledRecoveryGuard(identity,Path.Combine(directory,"guard"));var session=new Session();var lifecycle=new PreparedRoutingLifecycle(session,guard,Path.Combine(directory,"journal"));
        bool began=await lifecycle.Begin(new(true,ExecutionQualified:true),manifest,[resource]);
        File.WriteAllText(report+".prepared.json",JsonSerializer.Serialize(new{RunId=run,guard.TaskName,guard.ReceiptPath,Ready=began,PID=Environment.ProcessId}));
        if(crash){Process.GetCurrentProcess().Kill();return 1;}
        try
        {
            var result=await lifecycle.Finish();File.WriteAllText(report,JsonSerializer.Serialize(new{Ready=began,Status=lifecycle.Status,Result=result,session.Starts,session.Stops,TaskRemoved=guard.TaskName is null,NetworkMutation=false},new JsonSerializerOptions{WriteIndented=true}));return result.Status=="PASS"?0:1;
        }
        finally{await guard.RemoveOwnTask();}
    }
    private sealed class Guard:IIndependentRecoveryGuard
    {
        public bool Fail;public string Result="PASS";public int Arms,Removes;public List<string>? Order;
        public Task<GuardProof> Arm(string id,RecoveryManifest m,NetworkResource[] r,CancellationToken t){Arms++;Order?.Add("arm");if(Fail)throw new IOException("fixture");return Task.FromResult(new GuardProof(id,"SIMULATION_ONLY",true,true,false));}
        public Task<RollbackResult> WaitForRecovery(CancellationToken t)=>Task.FromResult(new RollbackResult(Result,[],[]));
        public Task RemoveOwnTask(){Removes++;return Task.CompletedTask;}
    }
    private sealed class Session:ISafetySession
    {public bool IsSimulation{get;set;}=true;public bool FailStart,FailBind;public int Starts,Stops;public List<string>? Order;public void RecoveryReady(GuardProof p,SafetyInputs i){if(FailBind)throw new IOException();}public Task Start(CancellationToken t){Starts++;Order?.Add("start");if(FailStart)throw new IOException();return Task.CompletedTask;}public Task Stop(CancellationToken t){Stops++;return Task.CompletedTask;}}
}

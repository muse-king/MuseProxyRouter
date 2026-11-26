using MuseProxyRouterV2.Core;
using System.Text.Json;
static class Phase1BTests
{
    public static void Run(Action<string,Action> test,Action<bool> check,string root)
    {
        Fixture F()=>new();
        void Denied(Action action){bool denied=false;try{action();}catch(InvalidDataException){denied=true;}check(denied);}
        test("owned bundle discovers new TUN and scoped route",()=>{var f=F();var m=OwnedRecoveryEngine.Plan(f.Request(),f.Capture(f.Run));check(m.Changes.Length==2&&m.Changes[0].After.Kind=="Tun");});
        test("new interface DNS recorded and removed with interface",()=>{var f=F();f.AddDns();check(OwnedRecoveryEngine.Plan(f.Request(),f.Capture(f.Run)).Changes.Length==2);check(f.Recover().Status=="PASS");});
        test("recovery live backend consumes owned claims using fake Windows actor",()=>{var f=F();check(f.Recover().Status=="PASS"&&f.Commands.SequenceEqual(new[]{"Route","Tun"})&&f.Values.Count==0);});
        test("owned rollback repeat is idempotent",()=>{var f=F();check(f.Recover().Status=="PASS");int n=f.Commands.Count;check(f.Recover().Status=="PASS"&&f.Commands.Count==n);});
        test("partial rollback returns BLOCKED and can resume",()=>{var f=F();f.FailTun=true;check(f.Recover().Status=="BLOCKED"&&f.Values.Count==1);f.FailTun=false;check(f.Recover().Status=="PASS");});
        test("unauthorized owned recovery executes no commands",()=>{var f=F();var r=OwnedRecoveryEngine.Execute(f.Request() with{OwnerAuthorized=false},f,f,true);check(r.Status=="BLOCKED"&&f.Commands.Count==0);});
        test("backend disabled without explicit permission",()=>{var f=F();check(OwnedRecoveryEngine.Execute(f.Request(),f,f,false).Status=="BLOCKED"&&f.Commands.Count==0);});
        test("foreign route prevents any owned mutation",()=>{var f=F();f.Foreign();check(f.Recover().Status=="BLOCKED"&&f.Commands.Count==0);});
        test("observed resource modified later is rejected",()=>{var f=F();var r=f.Request() with{Observed=f.Capture(f.Run)};f.Values[f.Route.Key]=f.Route with{Value="{\"Metric\":9}"};check(OwnedRecoveryEngine.Execute(r,f,f,true).Status=="BLOCKED"&&f.Commands.Count==0);});
        test("observed interface index drift refuses recovery",()=>{var f=F();var r=f.Request() with{Observed=f.Capture(f.Run)};f.Claims=f.Claims.Select(c=>c with{InterfaceIndex=43}).ToArray();check(OwnedRecoveryEngine.Execute(r,f,f,true).Status=="BLOCKED"&&f.Commands.Count==0);});
        test("existing interface cannot become owned",()=>{var f=F();var r=f.Request() with{Baseline=new([f.Tun],[f.TunClaim])};Denied(()=>OwnedRecoveryEngine.Plan(r,f.Capture(f.Run)));});
        test("unknown PnP identity refuses ownership",()=>{var f=F();f.Claims=f.Claims.Select(c=>c with{PnpInstanceId="PCI\\foreign"}).ToArray();check(f.Recover().Status=="BLOCKED"&&f.Commands.Count==0);});
        test("duplicate resource identities fail closed",()=>{var f=F();var a=f.Capture(f.Run);Denied(()=>{try{OwnedRecoveryEngine.Plan(f.Request(),a with{Resources=a.Resources.Append(f.Route).ToArray()});}catch(ArgumentException){throw new InvalidDataException();}});});
        test("postcondition failure is not success",()=>{var f=F();f.NoOp=true;check(f.Recover().Status=="BLOCKED");});
        test("60 second maximum enforced",()=>{var f=F();Denied(()=>OwnedRecoveryEngine.Plan(f.Request() with{TimeoutSeconds=61},f.Capture(f.Run)));});
        test("pending creation rediscovered after manager crash",()=>{var f=F();var r=f.Request() with{CreationPending=true,Observed=null};check(OwnedRecoveryEngine.Execute(r,f,f,true).Status=="PASS");});
        test("atomic creator checkpoint before and after actual observer",()=>{var f=F();string path=Path.Combine(root,"owned-atomic.json");var l=new OwnedWindowsSession(path,f);f.Empty=true;l.Prepare(f.Run,60,false);check(OwnedWindowsSession.Load(path).CreationPending);f.Empty=false;l.ObserveCreated();check(!OwnedWindowsSession.Load(path).CreationPending&&OwnedWindowsSession.Load(path).Observed!.Resources.Length==2);check(!Directory.GetFiles(root,"owned-atomic.json.*.tmp").Any());});
        test("creator checkpoint refuses existing run path",()=>{var f=F();string path=Path.Combine(root,"owned-reuse.json");var l=new OwnedWindowsSession(path,f);f.Empty=true;l.Prepare(f.Run,60,false);Denied(()=>l.Prepare(f.Run,60,false));});
        test("process claim cannot target test or unrelated app",()=>{Denied(()=>OwnedRecoveryEngine.StopOwnedProcess(new(Environment.ProcessId,1,Environment.ProcessPath!,"hash",1)));});
        test("read-only executor rejects mutation without elevation",()=>{bool blocked=false;try{new WindowsRecoveryCommands().Execute("throw 'must never run'");}catch(UnauthorizedAccessException){blocked=true;}check(blocked);});
        test("readonly permission remains separate from live qualification",()=>{var p=V2SafetyFactory.InspectCurrentWindows();check(!p.ExecutionQualified&&!p.RecoveryPrivilegeVerified&&!p.BackendQualified);});
    }
    private sealed class Fixture:IWindowsSessionObserver,IWindowsRecoveryCommands
    {
        public string Run=Guid.NewGuid().ToString("N");public Guid Guid=System.Guid.NewGuid();
        public NetworkResource Tun,Route;public WindowsResourceClaim TunClaim;public WindowsResourceClaim[] Claims;
        public Dictionary<string,NetworkResource> Values=new();public List<string> Commands=new();public bool FailTun,NoOp,Empty;
        public Fixture()
        {
            string name="MuseV2-"+Run;Tun=new("Tun",Guid.ToString(),JsonSerializer.Serialize(new{Name=name,PnpInstanceId="SWD\\fixture"}));Route=new("Route",Guid+"|0.0.0.0/1","{\"Metric\":1}");
            TunClaim=new(Run,Tun.Key,Guid,42,name,"SWD\\fixture");Claims=[TunClaim,TunClaim with{Key=Route.Key,DestinationPrefix="0.0.0.0/1",NextHop="0.0.0.0"}];Values[Tun.Key]=Tun;Values[Route.Key]=Route;
        }
        public OwnedRecoveryRequest Request()=>new(Run,60,true,new([],[]),null,false,[]);
        public WindowsObservation Capture(string run)=>Empty?new([],[]):new(Values.Values.ToArray(),Claims.Where(c=>Values.ContainsKey(c.Key)).ToArray());
        public NetworkResource? Read(WindowsResourceClaim c,string kind)=>Values.GetValueOrDefault(c.Key);
        public void Execute(string command)
        {
            string kind=command.Contains("Remove-NetRoute")?"Route":"Tun";Commands.Add(kind);
            if(kind=="Tun"&&FailTun)throw new IOException();if(NoOp)return;
            if(kind=="Route")Values.Remove(Route.Key);else{Values.Remove(Tun.Key);foreach(var k in Values.Keys.Where(k=>k.StartsWith("Dns:")).ToArray())Values.Remove(k);}
        }
        public RollbackResult Recover()=>OwnedRecoveryEngine.Execute(Request(),this,this,true);
        public void AddDns(){var d=new NetworkResource("Dns",Guid.ToString(),"{\"Mode\":\"Automatic\",\"Servers\":[]}");Values[d.Key]=d;Claims=Claims.Append(TunClaim with{Key=d.Key}).ToArray();}
        public void Foreign(){var d=new NetworkResource("Route","foreign","{\"Metric\":7}");Values[d.Key]=d;Claims=Claims.Append(TunClaim with{Key=d.Key,InterfaceGuid=System.Guid.NewGuid(),InterfaceIndex=3,InterfaceName="Ethernet"}).ToArray();}
    }
}

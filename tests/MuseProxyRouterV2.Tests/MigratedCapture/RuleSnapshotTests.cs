using System.Net;
using MuseProxyRouterV2.Core.Capture;

internal static class RuleSnapshotTests
{
 public static async Task<(int Passed,int Total)> RunAsync()
 {
  int passed=0,total=0;
  void Check(bool ok) { if(!ok) throw new InvalidOperationException("Assertion failed"); }
  async Task Test(string name,Func<Task> body) { total++; try { await body(); passed++; Console.WriteLine("PASS snapshot "+name); } catch(Exception e) {Console.WriteLine("FAIL snapshot "+name+": "+e);} }
  Task Sync(Action body) {body();return Task.CompletedTask;}
  ProcessRule[] Rules(RouteAction action) => [new(){Process="test.exe",Action=action}];
  await Test("toggle applies to new flow only",()=>Sync(()=>{
   var rules=new RuleSnapshot(new(){Rules=Rules(RouteAction.PROXY).ToList()}); var tracker=new FlowTracker();
   var key=new FlowKey(IPAddress.Loopback,51000,IPAddress.Parse("198.51.100.1"),443);
   FlowRoute Decide(FlowKey k) {var d=rules.Match("test.exe",null);return new(k,d.Action,d.Rule,"test.exe",1,100,false);}
   var first=tracker.Observe(key,true,false,false,100,()=>Decide(key),out _);
   rules.Replace(Rules(RouteAction.DIRECT));
   Check(tracker.Observe(key,false,true,false,101,()=>throw new Exception(),out _).Action==RouteAction.PROXY);
   var second=key with{LocalPort=51001}; Check(tracker.Observe(second,true,false,false,100,()=>Decide(second),out _).Action==RouteAction.DIRECT);
   rules.Replace(Rules(RouteAction.PROXY)); var third=key with{LocalPort=51002}; Check(tracker.Observe(third,true,false,false,100,()=>Decide(third),out _).Action==RouteAction.PROXY);
   Check(tracker.IsActive(first));
  }));
  await Test("snapshot copies mutable input",()=>Sync(()=>{var input=Rules(RouteAction.PROXY);var s=new RuleSnapshot(new(){Rules=input.ToList()});input[0].Action=RouteAction.DIRECT;Check(s.Match("test.exe",null).Action==RouteAction.PROXY);}));
  await Test("invalid update leaves old snapshot",()=>Sync(()=>{var s=new RuleSnapshot(new(){Rules=Rules(RouteAction.PROXY).ToList()});try{s.Replace([new(){Process="bad*"}]);throw new Exception("Expected rejection");}catch(InvalidDataException){}Check(s.Match("test.exe",null).Action==RouteAction.PROXY);}));
  await Test("path precedence survives updates",()=>Sync(()=>{var s=new RuleSnapshot(new());s.Replace([new(){Process="test.exe"},new(){Process="test.exe",Path=@"C:\Exact\test.exe",Action=RouteAction.DIRECT}]);Check(s.Match("test.exe",@"C:\Exact\test.exe").Action==RouteAction.DIRECT);Check(s.Match("test.exe",@"C:\NewHash\test.exe").Action==RouteAction.PROXY);Check(s.Match("unknown.exe",null).Action==RouteAction.DIRECT);}));
  await Test("concurrent readers and 2000 atomic updates",async()=>{var s=new RuleSnapshot(new(){Rules=Rules(RouteAction.PROXY).ToList()});var tasks=Enumerable.Range(0,4).Select(_=>Task.Run(()=>{for(int i=0;i<20000;i++){var d=s.Match("test.exe",null);Check(d.Action is RouteAction.PROXY or RouteAction.DIRECT);Check(d.Rule=="test.exe");}})).ToArray();for(int i=0;i<2000;i++)s.Replace(Rules(i%2==0?RouteAction.DIRECT:RouteAction.PROXY));await Task.WhenAll(tasks);});
  await Test("router update does not acquire resources",async()=>{await using var r=new Router(new(),_=>throw new Exception("Unexpected log"));r.UpdateRules(Rules(RouteAction.PROXY));Check(!r.Running&&r.OpenCaptureHandles==0&&r.ListenerPort==0&&r.ActiveSessions==0&&r.State==DataplaneState.STOPPED);});
  await Test("preexisting flow stays direct across update",()=>Sync(()=>{var t=new FlowTracker();var k=new FlowKey(IPAddress.Loopback,51010,IPAddress.Parse("198.51.100.2"),443);t.Preserve([k]);var s=new RuleSnapshot(new());s.Replace(Rules(RouteAction.PROXY));Check(t.Observe(k,true,false,false,100,()=>throw new Exception(),out _).Preexisting);}));
  Console.WriteLine($"SNAPSHOT_RESULT {passed}/{total}");return(passed,total);
 }
}



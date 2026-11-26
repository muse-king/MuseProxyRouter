using System.Net;
using System.Text.Json;
using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

static class CaptureIntegrationTests
{
    public static void Run(Action<string,Action> test,Action<bool> check)
    {
        var source=Configuration.Default();source.Enabled=true;
        var config=CaptureConfiguration.Convert(source);var engine=new C.RuleEngine(config);
        test("WinDivert Xray HTTP endpoint",()=>check(config.ProxyHost=="127.0.0.1"&&config.ProxyPort==20808));
        test("capture defaults match four audited processes",()=>check(source.ProcessRules.All(r=>engine.Match(r.ProcessName,null).Action==C.RouteAction.PROXY)));
        test("unmatched process stays DIRECT",()=>check(engine.Match("other.exe",null).Action==C.RouteAction.DIRECT));
        test("proxy upstream failure is strict per rule",()=>check(config.Rules.All(r=>r.FailurePolicy==C.ProxyFailurePolicy.STRICT_PROXY)));
        test("component names cannot recurse even with PROXY rule",()=>
        {foreach(var name in new[]{"xray.exe","MuseProxyRouterV2.exe","sing-box.exe","v2rayN.exe"})check(new C.RuleEngine(new(){Rules=[new(){ProcessName=name}]}).Match(name,null).Action==C.RouteAction.DIRECT);});
        test("Gateway01 and legacy VM and LAN endpoints are excluded",()=>check(new[]{"192.168.170.10","192.168.170.134","127.0.0.1","10.0.0.1","172.16.1.1"}.All(x=>C.RoutingBoundary.LocalControl(IPAddress.Parse(x)))));
        test("public IPv4 remains eligible",()=>check(!C.RoutingBoundary.LocalControl(IPAddress.Parse("198.51.100.9"))));
        test("disabled management has no PROXY matches",()=>{var off=Configuration.Default();check(CaptureConfiguration.Convert(off).Rules.All(r=>!r.Enabled));});
        test("disabled individual rule remains disabled",()=>{var c=Configuration.Default();c.Enabled=true;c.ProcessRules[0].Enabled=false;check(!CaptureConfiguration.Convert(c).Rules[0].Enabled);});
        test("sandbox helper requires separate audit",()=>{var c=Configuration.Default();c.ProcessRules.Add(new(){ProcessName="codex-windows-sandbox-service.exe"});try{CaptureConfiguration.Convert(c);throw new Exception();}catch(InvalidDataException){}});
        test("HTTP Xray inbound compatibility",()=>{using var j=JsonDocument.Parse(XrayConfiguration.Generate(new("fixture","fixture")));check(j.RootElement.GetProperty("inbounds")[0].GetProperty("protocol").GetString()=="http");});
        test("retained TUN candidate uses HTTP owned endpoint",()=>{using var j=JsonDocument.Parse(SingBoxConfiguration.Generate(source,localPort:20808));check(j.RootElement.GetProperty("outbounds")[0].GetProperty("type").GetString()=="http");});
        test("NO_INSTALL flag is mandatory",()=>check(C.CaptureAuthorization.NoInstallFlag==16));
        test("native public Router blocks before listener",()=>
        {var r=new C.Router(config,_=>{});try{r.StartAsync().GetAwaiter().GetResult();throw new Exception();}catch(UnauthorizedAccessException){}finally{r.DisposeAsync().AsTask().GetAwaiter().GetResult();}check(r.ListenerPort==0&&r.OpenCaptureHandles==0);});
        test("default integration cannot start any component",()=>
        {var core=new Core();var s=new IntegratedSession(core,new WinDivertProvider());try{s.StartRoutingAsync(source,new(true,true,true,true)).GetAwaiter().GetResult();throw new Exception();}catch(UnauthorizedAccessException){}check(core.Starts==0);});
        test("capture process-only recovery never creates undo operations",()=>
        {var empty=new WindowsObservation([],[]);var r=new OwnedRecoveryRequest(Guid.NewGuid().ToString("N"),60,true,empty,empty,false,[],true);check(OwnedRecoveryEngine.Plan(r,empty).Changes.Length==0);});
        test("capture recovery rejects foreign network drift",()=>
        {var empty=new WindowsObservation([],[]);var r=new OwnedRecoveryRequest(Guid.NewGuid().ToString("N"),60,true,empty,empty,false,[],true);var foreign=new WindowsObservation([new NetworkResource("Route","foreign","other")],[]);try{OwnedRecoveryEngine.Plan(r,foreign);throw new Exception();}catch(InvalidDataException){}});
        test("capture lease is exclusive and releases across async threads",()=>
        {string name=@"Local\MuseV2-Fixture-"+Guid.NewGuid().ToString("N");var lease=new CaptureLease(name);try{try{using var conflict=new CaptureLease(name);throw new Exception();}catch(InvalidOperationException){}}finally{Task.Run(lease.Dispose).GetAwaiter().GetResult();}using var again=new CaptureLease(name);});
        test("permission flags cannot replace independent recovery proof",()=>
        {var provider=new WinDivertProvider(new(true,true,true,true));try{provider.Preflight();throw new Exception();}catch(UnauthorizedAccessException){}});
    }
    private sealed class Core:IXrayCore
    {public int Starts;public CoreState State=>CoreState.Stopped;public Task StartAsync(CancellationToken t=default){Starts++;return Task.CompletedTask;}public Task StopAsync()=>Task.CompletedTask;}
}

using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

static class DesktopIntegrationTests
{
    public static void Run(Action<string,Action> test,Action<bool> check)
    {
        C.RouterConfig Config()=>new(){ProxyHost="127.0.0.1",ProxyPort=20828,Rules=[new(){Process="curl.exe",Path=Path.Combine(Environment.SystemDirectory,"curl.exe"),Line=GatewayLine.A,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY}]};
        void Rejected(C.RouterConfig cfg){try{DesktopRoutingSession.Validate(cfg);throw new Exception("Unsafe scope accepted");}catch(RoutingConfigurationException){}catch(InvalidDataException){}}
        test("desktop exact executable A and B accepted",()=>{var c=Config();check(DesktopRoutingSession.Validate(c).Rules[0].Line==GatewayLine.A);c.Rules[0].Line=GatewayLine.B;check(DesktopRoutingSession.Validate(c).Rules[0].Line==GatewayLine.B);});
        test("desktop DIRECT and disabled rules never become capture targets",()=>{var c=Config();c.Rules.Add(new(){Process="other.exe",Action=C.RouteAction.DIRECT});c.Rules.Add(new(){Process="disabled.exe",Enabled=false});check(DesktopRoutingSession.Validate(c).Rules.Count==1);});
        test("desktop rejects process name only",()=>{var c=Config();c.Rules[0].Path="";Rejected(c);});
        test("chrome name-only failure identifies rule and field",()=>{var c=Config();c.Rules.Add(new(){Process="chrome.exe",Path="",Line=GatewayLine.A,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY});try{DesktopRoutingSession.Validate(c);throw new Exception("accepted");}catch(RoutingConfigurationException e){check(e.RuleNumber==2 && e.Field=="ProcessPath");}c.Rules[1].Enabled=false;check(DesktopRoutingSession.Validate(c).Rules.Count==1);});
        test("rule editor gate rejects name-only before save",()=>{try{DesktopRoutingSession.ValidateRule(new(){Process="chrome.exe",Line=GatewayLine.A,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY});throw new Exception("accepted");}catch(RoutingConfigurationException e){check(e.Field=="ProcessPath");}});
        test("desktop rejects nonlocal upstream",()=>{var c=Config();c.ProxyHost="192.168.170.10";Rejected(c);});
        test("desktop rejects fail-open targets",()=>{var c=Config();c.Rules[0].FailurePolicy=C.ProxyFailurePolicy.FAIL_OPEN_DIRECT;Rejected(c);});
        test("desktop rejects empty capture scope",()=>{var c=Config();c.Rules.Clear();Rejected(c);});
        test("desktop lease refuses second instance and supports recovery",()=>{
            var name="Local\\MuseDesktopFixture-"+Guid.NewGuid().ToString("N");
            using(var first=new CaptureLease(name)){
                try{using var second=new CaptureLease(name);throw new Exception("Duplicate lease");}catch(InvalidOperationException){}
            }
            using var recovered=new CaptureLease(name);
        });
        test("occupied shared endpoint never adopts or stops existing Xray",()=>{
            if(DualLineRouting.PortFree(20808))return;
            var core=new XrayManager(new("Z:\\missing-xray.exe",new string('0',64)),"missing.dpapi","missing-b.dpapi");
            try{core.StartAsync().GetAwaiter().GetResult();throw new Exception("Occupied port accepted");}catch(IOException){}
            check(core.StartStage=="XrayPorts");check(core.OwnedPid is null && !DualLineRouting.PortFree(20808));core.StopAsync().GetAwaiter().GetResult();check(!DualLineRouting.PortFree(20808));
        });
        test("gateway reachability is separate from Router lifecycle",()=>{
            var listener=new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback,0);listener.Start();int port=((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            try { check(GatewayConnectivity.ProbeEndpointAsync(GatewayLine.B,"127.0.0.1",port).GetAwaiter().GetResult().TcpReachable); }
            finally { listener.Stop(); }
            var offline=GatewayConnectivity.ProbeEndpointAsync(GatewayLine.B,"127.0.0.1",port).GetAwaiter().GetResult();
            check(!offline.TcpReachable && offline.Status.Contains("TCP"));
        });
        foreach(var failure in new[]{"None","Lease","Driver","Core","Capture"})
            test("desktop transactional lifecycle "+failure,()=>Lifecycle(failure,Config(),check).GetAwaiter().GetResult());
    }
    private sealed class Lease(Action stop):IDisposable { public void Dispose()=>stop(); }
    private sealed class Core(List<string> events,bool fail):IXrayCore
    {
        public CoreState State {get;private set;}
        public Task StartAsync(CancellationToken token=default){events.Add("core-start");if(fail)throw new IOException("fixture");State=CoreState.LocalReady;return Task.CompletedTask;}
        public Task StopAsync(){events.Add("core-stop");State=CoreState.Stopped;return Task.CompletedTask;}
    }
    private static async Task Lifecycle(string failure,C.RouterConfig cfg,Action<bool> check)
    {
        var events=new List<string>();P0Tests.Capture? packet=null;
        var runtime=new DesktopSessionRuntime {
            IsAdministrator=()=>true,
            AcquireLease=()=>{events.Add("lease");if(failure=="Lease")throw new IOException("fixture");return new Lease(()=>events.Add("release"));},
            DriverReady=()=>failure!="Driver",PrepareDriver=()=>events.Add("driver"),PrepareOwner=()=>events.Add("job"),
            CreateCore=_=>new Core(events,failure=="Core"),
            CreateCapture=(config,diag,log)=>new C.Router(config,log,null,diag,new C.RouterRuntime {
                RequiresAdministrator=false,Snapshot=()=>[],OpenCapture=_=>{events.Add("capture");if(failure=="Capture")throw new IOException("fixture");return packet=new P0Tests.Capture();}
            },shared:true)
        };
        await using var diagnostics=new C.NetworkDiagnostics(new(Path.Combine(Path.GetTempPath(),"MuseDesktop-"+Guid.NewGuid().ToString("N"))));
        await using var session=new DesktopRoutingSession(new("unused",new string('0',64),"a","b"),runtime);
        bool failed=false;try{await session.StartAsync(cfg,diagnostics,_=>{});}catch(Exception){failed=true;}
        check(failed==(failure!="None"));
        var expectedStage=failure switch {"Lease"=>"CaptureLease","Driver"=>"WinDivertQualification","Core"=>"XrayStart","Capture"=>"WinDivertCapture",_=>"Running"};
        check(session.StartStage==expectedStage);
        if(failure=="None"){
            check(session.Router?.Running==true && session.CoreState==CoreState.LocalReady);
            cfg.Rules[0].Path=""; // Malformed current configuration cannot block disposal.
            await session.DisposeAsync();check(packet?.IsOpen==false && session.Router is null);
            check(events.IndexOf("lease")<events.IndexOf("driver") && events.IndexOf("driver")<events.IndexOf("core-start") && events.IndexOf("core-start")<events.IndexOf("capture"));
        }
        if(failure=="Lease")check(events.SequenceEqual(new[]{"lease"}));
        else check(events.Last()=="release");
        if(events.Contains("capture"))check(events.IndexOf("core-stop")<events.IndexOf("release"));
        check(session.Router is null);
    }
}

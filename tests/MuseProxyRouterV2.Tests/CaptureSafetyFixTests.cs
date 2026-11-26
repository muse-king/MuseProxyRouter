using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

static class CaptureSafetyFixTests
{
    public static C.ExactTestScope Scope()=>new("192.0.2.20",48123,"198.51.100.40",443);
    public static void Run(Action<string,Action> test,Action<bool> check)
    {
        test("native WMI parent and command identity preserved",()=>{if(!OperatingSystem.IsWindows())return;var self=CaptureProcessIdentity.Current();CaptureProcessIdentity.RequireAlive(self);check(self.ParentPid>0&&Convert.ToString(WindowsRecoveryCommands.ProcessProperty(self.Pid,"CommandLine"))!.Contains("MuseProxyRouterV2.Tests"));});
        test("native WMI invalid PID and property rejected",()=>{foreach(var pair in new[]{(0,"CommandLine"),(Environment.ProcessId,"Password")}){bool rejected=false;try{WindowsRecoveryCommands.ProcessProperty(pair.Item1,pair.Item2);}catch(InvalidDataException){rejected=true;}check(rejected);}});
        var scope=Scope();int relay=48124;string filter=scope.Generate(relay);
        C.RouterConfig Shared()=>new(){ProxyHost="127.0.0.1",ProxyPort=20808,Rules=[new(){ProcessName="fixture.exe",ProcessPath=Path.GetFullPath("fixture.exe"),FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY}]};
        test("shared explicit target accepted",()=>C.SharedCapture.Validate(Shared()));
        test("shared unqualified public entry remains blocked",()=>{bool rejected=false;try{C.SharedCapture.Create(Shared(),null!);}catch(UnauthorizedAccessException){rejected=true;}check(rejected);});
        test("shared missing target path rejected",()=>{var c=Shared();c.Rules[0].ProcessPath="";bool rejected=false;try{C.SharedCapture.Validate(c);}catch(InvalidDataException){rejected=true;}check(rejected);});
        test("shared fail-open target rejected",()=>{var c=Shared();c.Rules[0].FailurePolicy=C.ProxyFailurePolicy.FAIL_OPEN_DIRECT;bool rejected=false;try{C.SharedCapture.Validate(c);}catch(InvalidDataException){rejected=true;}check(rejected);});
        test("shared external proxy and empty rules rejected",()=>{foreach(var c in new[]{new C.RouterConfig{Rules=[]},new C.RouterConfig{ProxyHost="192.168.170.10"}}){bool rejected=false;try{C.SharedCapture.Validate(c);}catch(InvalidDataException){rejected=true;}check(rejected);}});
        test("scope JSON excludes derived IPv4 socket properties",()=>check(JsonSerializer.Deserialize<C.ExactTestScope>(JsonSerializer.Serialize(scope))==scope&&!JsonSerializer.Serialize(scope).Contains("ScopeId")));
        test("scoped capture no true/loopback/PID kernel claim",()=>check(!filter.Contains("true")&&!filter.Contains("processId")&&filter.Contains("not loopback")&&filter.Contains("not fragment")));
        test("exact original tuple eligible",()=>check(scope.Contains(scope.Key,relay,true,false)));
        test("only exact relay reverse-port tuple eligible",()=>check(scope.Contains(scope.Key with{LocalPort=relay,RemotePort=scope.LocalPort},relay,true,false)));
        test("inbound packets excluded",()=>check(!scope.Contains(scope.Key,relay,false,false)));
        test("loopback and impostor excluded",()=>check(!scope.Contains(scope.Key,relay,true,true)&&!scope.Contains(scope.Key,relay,true,false,impostor:true)));
        test("fragment excluded",()=>check(!scope.Contains(scope.Key,relay,true,false,fragment:true)));
        test("gateway excluded at tuple filter",()=>check(!scope.Contains(scope.Key with{Remote=IPAddress.Parse("192.168.170.134")},relay,true,false)));
        test("localhost Xray excluded at tuple filter",()=>check(!scope.Contains(scope.Key with{Remote=IPAddress.Loopback,RemotePort=20808},relay,true,true)));
        test("unrelated tuple mutations excluded",()=>check(!scope.Contains(scope.Key with{LocalPort=48125},relay,true,false)&&!scope.Contains(scope.Key with{RemotePort=80},relay,true,false)&&!scope.Contains(scope.Key with{Local=IPAddress.Parse("192.0.2.21")},relay,true,false)&&!scope.Contains(scope.Key with{Remote=IPAddress.Parse("198.51.100.41")},relay,true,false)));
        test("invalid test ranges rejected",()=>{foreach(var s in new[]{scope with{LocalAddress="127.0.0.1"},scope with{LocalAddress="192.168.170.134"},scope with{RemoteAddress="192.168.170.134"},scope with{RemoteAddress="10.0.0.1"},scope with{RemoteAddress="::1"},scope with{LocalPort=20808}}){bool fail=false;try{s.Validate();}catch(InvalidDataException){fail=true;}check(fail);}});
        test("relay collisions rejected",()=>{foreach(var p in new[]{scope.LocalPort,20808,0}){bool fail=false;try{scope.Generate(p);}catch(InvalidDataException){fail=true;}check(fail);}});
        test("public native Router rejects missing scope before resources",()=>{var router=new C.Router(new(),_=>{});try{router.StartAsync().GetAwaiter().GetResult();throw new Exception();}catch(UnauthorizedAccessException){}check(router.ListenerPort==0&&router.OpenCaptureHandles==0);router.DisposeAsync().AsTask().GetAwaiter().GetResult();});
        test("public native Router rejects missing owner with exact scope",()=>{var router=new C.Router(new(),_=>{},testScope:scope);try{router.StartAsync().GetAwaiter().GetResult();throw new Exception();}catch(UnauthorizedAccessException){}check(router.ListenerPort==0&&router.OpenCaptureHandles==0);router.DisposeAsync().AsTask().GetAwaiter().GetResult();});
        test("fault visible before cancellation cannot return Start success",()=>
        {
            var capture=new P0Tests.Capture();var runtime=new C.RouterRuntime{RequiresAdministrator=false,Snapshot=()=>[],OpenCapture=_=>capture};
            var router=new C.Router(new(),_=>{},null,null,runtime);
            try{router.StartAsync().GetAwaiter().GetResult();router.Health.Fault(new IOException("fixture"));bool refused=false;try{router.StartAsync().GetAwaiter().GetResult();}catch(InvalidOperationException){refused=true;}check(refused&&router.OpenCaptureHandles==1);}
            finally{router.DisposeAsync().AsTask().GetAwaiter().GetResult();}
        });
    }
    public static int NativeFilter(string report)
    {
        var results=new List<object>();int passed=0,total=0;string? error=null;
        try
        {
            var s=Scope();var filter=s.Generate(48124);C.CaptureFilterValidation.Compile(filter);
            void Test(string name,C.FlowKey key,bool outbound,bool loopback,bool expected,bool fragment=false,bool impostor=false)
            {
                byte[] packet=new byte[40],address=new byte[80];packet[0]=0x45;packet[3]=40;packet[8]=64;packet[9]=6;packet[32]=0x50;
                key.Local.GetAddressBytes().CopyTo(packet,12);key.Remote.GetAddressBytes().CopyTo(packet,16);
                BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20),checked((ushort)key.LocalPort));BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22),checked((ushort)key.RemotePort));
                BinaryPrimitives.WriteUInt32LittleEndian(address.AsSpan(8),(outbound?1u<<17:0)|(loopback?1u<<18:0)|(impostor?1u<<19:0));if(fragment)packet[6]=0x20;
                bool actual=C.CaptureFilterValidation.Evaluate(filter,packet,address);total++;if(actual==expected)passed++;results.Add(new{Name=name,Expected=expected,Actual=actual,Pass=actual==expected});
            }
            Test("original",s.Key,true,false,true);Test("relay",s.Key with{LocalPort=48124,RemotePort=s.LocalPort},true,false,true);
            Test("inbound",s.Key,false,false,false);Test("loopback",s.Key,true,true,false);Test("impostor",s.Key,true,false,false,impostor:true);Test("fragment",s.Key,true,false,false,true);
            Test("localhost",s.Key with{Remote=IPAddress.Loopback},true,false,false);Test("134",s.Key with{Remote=IPAddress.Parse("192.168.170.134")},true,false,false);
            Test("Xray",s.Key with{Remote=IPAddress.Loopback,RemotePort=20808},true,true,false);
            var random=new Random(177);
            for(int i=0;i<64;i++)Test("unrelated-"+i,s.Key with{LocalPort=random.Next(2000,45000),RemotePort=random.Next(1,440)},true,false,false);
        }
        catch(Exception ex){error=ex.GetType().Name+"/0x"+ex.HResult.ToString("X8");}
        File.WriteAllText(report,JsonSerializer.Serialize(new{Passed=passed,Total=total,Error=error,Results=results,CaptureOpened=false,DriverChanged=false,Validation="REAL_DLL_COMPILE_EVAL_SYNTHETIC_PACKETS"},new JsonSerializerOptions{WriteIndented=true}));return error is null&&passed==total?0:1;
    }
    public static async Task<int> NativeProcesses(string app,string recovery,string root)
    {
        System.IO.Directory.CreateDirectory(root);var rows=new List<object>();int passed=0,total=0;
        var host=new ComponentIdentity(Path.GetFullPath(app),CaptureProcessIdentity.Hash(app));var rescue=new ComponentIdentity(Path.GetFullPath(recovery),CaptureProcessIdentity.Hash(recovery));
        var manager=CaptureProcessIdentity.Current();
        foreach(string scenario in new[]{"NormalAndRepeat","ManagerHungActorHung","WorkerCrash","WrongRunIdRejected"})
        {
            total++;string run=Guid.NewGuid().ToString("N");var directory=Path.Combine(root,run);var plan=new CaptureProcessPlan(run,directory,manager,host,Scope(),DateTimeOffset.UtcNow.AddSeconds(25),Fault:scenario=="WorkerCrash"?"WorkerCrash":scenario.Contains("Hung")?"Hang":"None",Recovery:rescue);
            string path=Path.Combine(directory,"plan.json");Process? child=null,guard=null;string? error=null;bool ok=false;
            try
            {
                (child,guard)=await new IsolatedCaptureController(host,rescue).Start(plan,path);
                var limit=DateTime.UtcNow.AddSeconds(8);while(!File.Exists(plan.PathOf("host.state.json"))||JsonSerializer.Deserialize<CaptureHostState>(File.ReadAllBytes(plan.PathOf("host.state.json")))!.Phase=="AwaitingIndependentGuard")
                {if(child.HasExited||DateTime.UtcNow>=limit)break;await Task.Delay(50);}
                if(scenario=="ManagerHungActorHung")Thread.Sleep(27000); // no cooperation from this manager thread
                else if(scenario=="WrongRunIdRejected")
                {
                    var saved=File.ReadAllBytes(plan.PathOf("host.identity.json"));var claim=JsonSerializer.Deserialize<CaptureHostIdentity>(saved)!;
                    CaptureProcessPlan.Save(plan.PathOf("host.identity.json"),claim with{RunId=Guid.NewGuid().ToString("N")});var rejected=await CaptureEmergencyStop.Stop(path,"WrongRunId");
                    if(rejected.Status!="BLOCKED"||child.HasExited)throw new Exception("Unrelated identity was not protected");
                    File.WriteAllBytes(plan.PathOf("host.identity.json"),saved);await CaptureEmergencyStop.Stop(path,"ManualStop");
                }
                else if(scenario=="NormalAndRepeat")
                {
                    bool duplicateBlocked=false;try{await new IsolatedCaptureController(host,rescue).Start(plan,path);}catch(IOException){duplicateBlocked=true;}
                    if(!duplicateBlocked||child.HasExited)throw new Exception("Duplicate start changed active ownership");
                    var first=await CaptureEmergencyStop.Stop(path,"ManualStop");var again=await CaptureEmergencyStop.Stop(path,"RepeatStop");if(first.Status!="PASS"||again.Status!="PASS")throw new Exception("Idempotent stop failed");
                }
                using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(15));await guard.WaitForExitAsync(timeout.Token);await child.WaitForExitAsync(timeout.Token);
                var result=JsonSerializer.Deserialize<CaptureEmergencyResult>(File.ReadAllBytes(plan.PathOf("guard.result.json")))!;
                ok=result.Status=="PASS"&&result.ProcessExited&&result.ResourceReleased;
                if(scenario=="ManagerHungActorHung")ok&=result.Trigger=="Timeout";
            }
            catch(Exception ex){error=ex.ToString();}
            finally
            {
                if(child is not null){if(!child.HasExited){child.Kill();child.WaitForExit(5000);}child.Dispose();}
                if(guard is not null){if(!guard.HasExited){guard.Kill();guard.WaitForExit(5000);}guard.Dispose();}
                try{CaptureWatchTask.RemoveOwn(plan,path);}catch(Exception ex){ok=false;error=(error??"")+"; Cleanup: "+ex.GetType().Name;}
            }
            if(ok)passed++;rows.Add(new{Scenario=scenario,Status=ok?"PASS":"FAIL",Error=error,Directory=directory});
            File.WriteAllText(Path.Combine(root,"results.json"),JsonSerializer.Serialize(new{Passed=passed,Total=total,Results=rows,Mode="MOCK_CAPTURE_REAL_WINDOWS_PROCESSES_AND_SCHEDULED_WATCHDOG",CaptureOpened=false},new JsonSerializerOptions{WriteIndented=true}));
            if(error is not null&&error.Contains("0xc0e9",StringComparison.OrdinalIgnoreCase))break;
        }
        total++;
        bool reservationPassed=false;string? bindError=null;Process? client=null;
        try
        {
            var local=System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces().SelectMany(n=>n.GetIPProperties().UnicastAddresses)
                .Select(x=>x.Address).First(a=>a.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork&&!IPAddress.IsLoopback(a));
            int port;
            using(var choose=new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,System.Net.Sockets.SocketType.Stream,System.Net.Sockets.ProtocolType.Tcp))
            {choose.ExclusiveAddressUse=true;choose.Bind(new IPEndPoint(local,0));port=((IPEndPoint)choose.LocalEndPoint!).Port;}
            string run=Guid.NewGuid().ToString("N");var folder=Path.Combine(root,run);System.IO.Directory.CreateDirectory(folder);
            var plan=new CaptureProcessPlan(run,folder,manager,host,new(local.ToString(),port,"198.51.100.40",443),DateTimeOffset.UtcNow.AddSeconds(20),Recovery:rescue);
            var file=plan.PathOf("plan.json");CaptureProcessPlan.Save(file,plan);var start=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,CreateNoWindow=true};start.ArgumentList.Add("--capture-client-bind");start.ArgumentList.Add(file);client=Process.Start(start)!;
            var deadline=DateTime.UtcNow.AddSeconds(10);while(!File.Exists(plan.PathOf("client.reservation.json")))
            {if(client.HasExited||DateTime.UtcNow>=deadline)throw new IOException("测试客户端未完成独占绑定。");await Task.Delay(50);}
            var bound=JsonSerializer.Deserialize<CaptureClientReservation>(File.ReadAllBytes(plan.PathOf("client.reservation.json")))!;
            CaptureProcessIdentity.RequireAlive(bound.Client);CaptureProcessIdentity.RequireCommand(bound.Client.Pid,"--capture-client-bind",file);
            bool refused=false;
            try{using var conflict=new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,System.Net.Sockets.SocketType.Stream,System.Net.Sockets.ProtocolType.Tcp);conflict.ExclusiveAddressUse=true;conflict.Bind(new IPEndPoint(local,port));}
            catch(System.Net.Sockets.SocketException){refused=true;}
            CaptureProcessPlan.Save(plan.PathOf("client.stop.json"),new{run});using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(5));await client.WaitForExitAsync(timeout.Token);
            using var freed=new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,System.Net.Sockets.SocketType.Stream,System.Net.Sockets.ProtocolType.Tcp);freed.ExclusiveAddressUse=true;freed.Bind(new IPEndPoint(local,port));
            reservationPassed=refused&&bound.Exclusive&&bound.Scope==plan.Scope;
        }
        catch(Exception error){bindError=error.ToString();}
        finally{if(client is not null){if(!client.HasExited){client.Kill();client.WaitForExit(5000);}client.Dispose();}}
        if(reservationPassed)passed++;rows.Add(new{Scenario="ExclusiveSocketReservationAndRelease",Status=reservationPassed?"PASS":"FAIL",Error=bindError});
        File.WriteAllText(Path.Combine(root,"results.json"),JsonSerializer.Serialize(new{Passed=passed,Total=total,Results=rows,Mode="MOCK_CAPTURE_REAL_WINDOWS_PROCESSES_AND_SCHEDULED_WATCHDOG",CaptureOpened=false},new JsonSerializerOptions{WriteIndented=true}));
        return passed==total&&total==5?0:1;
    }
}

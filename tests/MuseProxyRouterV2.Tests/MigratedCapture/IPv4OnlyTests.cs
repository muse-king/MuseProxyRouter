using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using MuseProxyRouterV2.Core.Capture;

internal static class IPv4OnlyTests
{
    public static async Task<(int Passed, int Total)> RunAsync()
    {
        int passed=0,total=0;
        void Check(bool ok) { if (!ok) throw new InvalidOperationException("Assertion failed"); }
        async Task Test(string name,Func<Task> run) { total++;try{await run();passed++;Console.WriteLine("PASS IPv4-only "+name);}catch(Exception e){Console.WriteLine("FAIL IPv4-only "+name+": "+e);} }
        Task Sync(Action run){run();return Task.CompletedTask;}
        await Test("unsupported packet families cannot be parsed or rewritten",()=>Sync(()=>{
            foreach(var kind in new byte[]{0x60,0x00,0x50}) {var bytes=new byte[60];bytes[0]=kind;bytes[6]=6;bytes[4]=0;bytes[5]=20;bytes[52]=0x50;Check(TcpPacket.Parse(bytes,bytes.Length) is null);}
        }));
        await Test("unsupported mappings are rejected before policy evaluation",()=>Sync(()=>{
            var tracker=new FlowTracker();var unsupported=new FlowKey(IPAddress.IPv6Loopback,12345,IPAddress.Parse("2001:db8::1"),443);
            tracker.Preserve([unsupported]);Check(tracker.Statistics.ActiveFlows==0);
            try{tracker.Observe(unsupported,true,false,false,1,()=>throw new Exception("Policy must not run"),out _);throw new Exception("Unsupported flow accepted");}catch(NotSupportedException){}
            Check(tracker.ByRelayEndpoint(12345,unsupported.Local,unsupported.Remote) is null && tracker.Statistics.PortMappings==0);
        }));
        await Test("IPv6 CONNECT rejected with zero bytes written",async()=>{
            using var stream=new MemoryStream();try{await ConnectTunnel.NegotiateAsync(stream,"2001:db8::1",443,default);throw new Exception("Accepted");}catch(NotSupportedException){}Check(stream.Length==0);
        });
        await Test("unsupported target never reaches proxy or fail-open",async()=>{
            var proxy=new TcpListener(IPAddress.Loopback,0);proxy.Start();try{
                foreach(var policy in Enum.GetValues<ProxyFailurePolicy>()){
                    bool callback=false;
                    try{using var c=await ConnectTunnel.OpenAsync(new(){ProxyHost="127.0.0.1",ProxyPort=((IPEndPoint)proxy.LocalEndpoint).Port},new(IPAddress.IPv6Loopback,443),_=>callback=true,default,policy:policy);throw new Exception("Accepted");}catch(NotSupportedException){}
                    Check(!callback&&!proxy.Pending());
                }
                try{using var c=await ConnectTunnel.OpenDirectAsync(new(IPAddress.IPv6Loopback,443),default);throw new Exception("Accepted");}catch(NotSupportedException){}
            }finally{proxy.Stop();}
        });
        await Test("legacy IPv6 config migration preserves policies and backup",async()=>{
            var root=Path.Combine(Path.GetTempPath(),"MuseIPv4Migration-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
            var path=Path.Combine(root,"config.json");
            var original=JsonSerializer.Serialize(new RouterConfig{Rules=[new(){Process="ChatGPT.exe",FailurePolicy=ProxyFailurePolicy.STRICT_PROXY},new(){Process="chrome.exe",Action=RouteAction.DIRECT},new(){Process="codex.exe"}]});
            original=original.Insert(1,"\"CaptureIPv6\":true,");await File.WriteAllTextAsync(path,original);
            var store=new ConfigStore(path);var loaded=store.Load();Check(store.RecoveryMessage?.Contains("legacy CaptureIPv6") == true);Check(await File.ReadAllTextAsync(path)==original);
            Check(loaded.Rules.Count==3&&loaded.Rules[0].FailurePolicy==ProxyFailurePolicy.STRICT_PROXY&&loaded.Rules[1].Action==RouteAction.DIRECT&&loaded.FailOpen&&loaded.ProxyPort==15236);
            await store.SaveAsync(loaded);Check(!File.ReadAllText(path).Contains("CaptureIPv6")&&File.ReadAllText(path+".bak")==original);
        });
        await Test("IPv6 upstream endpoint is explicitly invalid",()=>Sync(()=>{
            foreach(var host in new[]{"::1","[::1]"})try{new RouterConfig{ProxyHost=host}.Validate();throw new Exception("Accepted");}catch(InvalidDataException){}
        }));
        foreach(var policy in Enum.GetValues<ProxyFailurePolicy>()) await Test(policy+" starts with IPv4 capture only and joins workers",async()=>{
            var captures=new List<P0Tests.Capture>();var filters=new List<string>();
            var runtime=new RouterRuntime{RequiresAdministrator=false,Snapshot=()=>[],OpenCapture=filter=>{filters.Add(filter);var c=new P0Tests.Capture();captures.Add(c);return c;}};
            await using var router=new Router(new(){Rules=[new(){Process="fixture.exe",FailurePolicy=policy}]},_=>{},null,null,runtime);
            for(int i=0;i<3;i++){
                await router.StartAsync();Check(router.Running&&router.OpenCaptureHandles==1&&router.ListenerPort>0);
                Check(filters[^1].StartsWith("ip and tcp")&&!filters[^1].Contains("ipv6"));
                router.UpdateRules([new(){Process="fixture.exe",FailurePolicy=policy}]);
                await router.StopAsync();Check(router.ListenerPort==0&&router.ActiveSessions==0&&router.OpenCaptureHandles==0&&!captures[^1].IsOpen);
            }
        });
        await Test("diagnostics state unsupported scope without claiming capture",async()=>{
            var root=Path.Combine(Path.GetTempPath(),"MuseIPv4Scope-"+Guid.NewGuid().ToString("N"));await using var d=new NetworkDiagnostics(new(root));
            Check(d.Summary().Contains("STRICT_PROXY scope=captured IPv4 TCP"));Check(d.ExportReport().Contains("IPV4_TCP_ONLY"));
            Check(NetworkObservation.Classify(new(1,"fixture.exe","::1",1234,"2001:db8::1",443,"TCP6","5"))=="IPV6_OUTSIDE_CAPTURE_PATH_UNKNOWN");
        });
        Console.WriteLine($"IPV4_ONLY_RESULT {passed}/{total}");return(passed,total);
    }
}



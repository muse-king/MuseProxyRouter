using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

static class DualLineTests
{
    public static void Run(Action<string,Action> test,Action<bool> check)
    {
        var config=new C.RouterConfig{Rules=[new(){ProcessName="a.exe",Line=GatewayLine.A},new(){ProcessName="b.exe",Line=GatewayLine.B},new(){ProcessName="old.exe"}]};
        test("dual process A/B selection and strict default",()=>{
            var e=new C.RuleEngine(config);check(e.Match("a.exe",null).Line==GatewayLine.A&&e.Match("b.exe",null).Line==GatewayLine.B);
            check(e.Match("a.exe",null).FailurePolicy==C.ProxyFailurePolicy.STRICT_PROXY);});
        test("legacy and unmatched rules preserved",()=>{var e=new C.RuleEngine(config);check(e.Match("old.exe",null).Line==GatewayLine.Legacy&&e.Match("old.exe",null).FailurePolicy==C.ProxyFailurePolicy.FAIL_OPEN_DIRECT&&e.Match("other.exe",null).Action==C.RouteAction.DIRECT);});
        test("dual endpoints fixed and distinct",()=>{check(DualLineRouting.Endpoint(config,GatewayLine.A)==("127.0.0.1",20818)&&DualLineRouting.Endpoint(config,GatewayLine.B)==("127.0.0.1",20819)&&DualLineRouting.Endpoint(config,GatewayLine.Legacy)==(config.ProxyHost,config.ProxyPort));});
        test("dual rule roundtrip and omitted default",()=>{var c=JsonSerializer.Deserialize<C.RouterConfig>(JsonSerializer.Serialize(config))!;check(c.Rules[1].Line==GatewayLine.B&&new C.ProcessRule().Line==GatewayLine.Legacy);});
        test("invalid line fails validation",()=>{var c=new C.RouterConfig{Rules=[new(){ProcessName="bad.exe",Line=(GatewayLine)99}]};try{c.Validate();throw new Exception();}catch(InvalidDataException){}});
        test("DIRECT plus explicit line rejected",()=>{var c=new C.RouterConfig{Rules=[new(){ProcessName="bad.exe",Line=GatewayLine.B,Action=C.RouteAction.DIRECT}]};try{c.Validate();throw new Exception();}catch(InvalidDataException){}});
        test("rule snapshot and existing decision retain line",()=>{var s=new C.RuleSnapshot(config);var before=s.Match("a.exe",null);s.Replace([new(){ProcessName="a.exe",Line=GatewayLine.B}]);check(before.Line==GatewayLine.A&&s.Match("a.exe",null).Line==GatewayLine.B);});
        test("flow tracker preserves selected line through relay lookup",()=>{
            var tracker=new C.FlowTracker();var key=new C.FlowKey(IPAddress.Parse("192.0.2.1"),53000,IPAddress.Parse("198.51.100.1"),443);
            var row=tracker.Observe(key,true,false,false,1,()=>new(key,C.RouteAction.PROXY,"B","b.exe",42,1,false){Line=GatewayLine.B,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY},out _);
            var repeated=tracker.Observe(key,false,true,false,2,()=>throw new Exception("must not rematch"),out _);
            check(row.Decision.Line==GatewayLine.B&&repeated.Decision.Line==GatewayLine.B);
        });
        test("Xray self bypass even with line selection",()=>check(new C.RuleEngine(new(){Rules=[new(){ProcessName="xray.exe",Line=GatewayLine.B}]}).Match("xray.exe",null).Action==C.RouteAction.DIRECT));
        test("manager configuration preserves line",()=>{var c=new Configuration{Enabled=true,ProcessRules=[new(){ProcessName="b.exe",Line=GatewayLine.B}]};check(CaptureConfiguration.Convert(c).Rules[0].Line==GatewayLine.B);});
        test("Xray dual topology has no DIRECT and correct mapping",()=>{
            using var j=JsonDocument.Parse(DualLineRouting.Generate(new("fixture-a","not-a-real-password-a"),new("fixture-b","not-a-real-password-b")));var root=j.RootElement;
            check(root.GetProperty("outbounds")[0].GetProperty("protocol").GetString()=="blackhole"&&root.GetProperty("inbounds").GetArrayLength()==3);
            check(root.GetProperty("routing").GetProperty("rules")[1].GetProperty("outboundTag").GetString()=="gateway-b");
            check(root.GetProperty("outbounds")[1].GetProperty("settings").GetProperty("address").GetString()==Gateway01.Address&&root.GetProperty("outbounds")[2].GetProperty("settings").GetProperty("address").GetString()=="192.168.170.11");});
        test("B credential binding rejects A and preserves independent secret",()=>{
            var path=Path.Combine(Path.GetTempPath(),"MuseDual-"+Guid.NewGuid().ToString("N")+".dpapi");
            try{var c=new GatewayCredential("fixture-b","not-real-b");GatewaySecrets.Save(c,path,GatewayLine.B);check(GatewaySecrets.Load(path,GatewayLine.B)==c);
                try{GatewaySecrets.Load(path,GatewayLine.A);throw new Exception();}catch(InvalidDataException){}
                try{GatewaySecrets.Save(c,path,GatewayLine.A);throw new Exception();}catch(IOException){}
            }finally{if(File.Exists(path))File.Delete(path);}
        });
        test("dual credentials cannot be missing",()=>{try{DualLineRouting.Generate(new("a","b"),new("", ""));throw new Exception();}catch(InvalidDataException){}});
        test("A/B actual CONNECT and failed line no direct fallback",()=>Network(check).GetAwaiter().GetResult());
    }
    private static async Task Network(Action<bool> check)
    {
        if(!DualLineRouting.PortFree(20818)||!DualLineRouting.PortFree(20819))throw new IOException("Fixture ports occupied; nothing stopped.");
        var target=new TcpListener(IPAddress.Loopback,0);target.Start();
        var a=new TcpListener(IPAddress.Loopback,20818);var b=new TcpListener(IPAddress.Loopback,20819);
        try{
            a.Start();b.Start();var cfg=new C.RouterConfig();var destination=(IPEndPoint)target.LocalEndpoint;
            foreach(var line in new[]{GatewayLine.A,GatewayLine.B}){
                var accept=(line==GatewayLine.A?a:b).AcceptTcpClientAsync();
                var connect=C.ConnectTunnel.OpenAsync(cfg,destination,_=>{},CancellationToken.None,line:line);
                using var server=await accept.WaitAsync(TimeSpan.FromSeconds(3));var stream=server.GetStream();var bytes=new byte[4096];int n=await stream.ReadAsync(bytes).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
                check(Encoding.ASCII.GetString(bytes,0,n).StartsWith($"CONNECT 127.0.0.1:{destination.Port} "));
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n\r\n"));using var client=await connect;
            }
            foreach(var line in new[]{GatewayLine.A,GatewayLine.B}){
                var stopped=line==GatewayLine.A?a:b;var alive=line==GatewayLine.A?b:a;stopped.Stop();
                try{using var bad=await C.ConnectTunnel.OpenAsync(cfg,destination,_=>{},CancellationToken.None,policy:C.ProxyFailurePolicy.FAIL_OPEN_DIRECT,line:line);throw new Exception("Unexpected success");}catch(SocketException){}
                check(!target.Pending()); // A DIRECT fallback would connect to this listener.
                var goodTask=C.ConnectTunnel.OpenAsync(cfg,destination,_=>{},CancellationToken.None,line:line==GatewayLine.A?GatewayLine.B:GatewayLine.A);
                using var accepted=await alive.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(3));await accepted.GetStream().WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n\r\n"));using var good=await goodTask;
                stopped.Start();
            }
        }finally{a.Stop();b.Stop();target.Stop();}
    }
}

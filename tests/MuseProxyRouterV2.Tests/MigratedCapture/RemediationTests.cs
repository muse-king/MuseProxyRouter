using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Buffers.Binary;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MuseProxyRouterV2.Core.Capture;

internal static class RemediationTests
{
    public static async Task<(int Passed, int Total)> RunAsync(bool reproduceOnly = false, bool scopedRouting = false)
    {
        int passed = 0, total = 0;
        async Task Test(string name, Func<Task> run) { total++; try { await run(); passed++; Console.WriteLine("PASS remediation " + name); } catch (Exception ex) { Console.WriteLine("FAIL remediation " + name + ": " + ex); } }
        void Check(bool value) { if (!value) throw new Exception("Assertion failed"); }
        await Test("CONNECT valid 204 establishes opaque tunnel", async () => {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var server = new TcpListener(IPAddress.Loopback, 0); server.Start();
            try {
                var responder = Task.Run(async () => { using var peer = await server.AcceptTcpClientAsync(deadline.Token); await Header(peer.GetStream(), deadline.Token); await peer.GetStream().WriteAsync("HTTP/1.1 204 Established\r\n\r\nopaque"u8.ToArray(), deadline.Token); });
                using var client = new TcpClient(); await client.ConnectAsync((IPEndPoint)server.LocalEndpoint, deadline.Token);
                await ConnectTunnel.NegotiateAsync(client.GetStream(), "198.51.100.1", 443, deadline.Token);
                var bytes = new byte[6]; await client.GetStream().ReadExactlyAsync(bytes, deadline.Token); Check(Encoding.ASCII.GetString(bytes) == "opaque"); await responder;
            } finally { server.Stop(); }
        });
        if (!reproduceOnly) {
          await Test("IPv4 packet redirect restores exact addresses and ports", () => {
              foreach (var local in new[] { "192.0.2.1", "127.0.0.1" }) {
                  var ip = IPAddress.Parse(local);
                  var remote = IPAddress.Parse("198.51.100.2"); var packet = Packet(ip, remote); var original = packet.ToArray();
                  var parsed = TcpPacket.Parse(packet, packet.Length)!; Check(parsed.Key.Local.Equals(ip) && parsed.Key.Remote.Equals(remote));
                  parsed.Redirect(55000, new byte[80]); var redirected = TcpPacket.Parse(packet, packet.Length)!; Check(redirected.Key.RemotePort == 55000);
                  // Simulate response from the local relay, then restore original remote peer.
                  var response = Packet(IPAddress.Loopback, redirected.Key.Local, 55000, 51000);
                  if (!IPAddress.IsLoopback(ip)) response = Packet(ip, remote, 55000, 51000);
                  TcpPacket.Parse(response, response.Length)!.Restore(new(new(ip,51000,remote,443),RouteAction.PROXY,"test","test.exe",1,1,false),new byte[80]);
                  var restored = TcpPacket.Parse(response,response.Length)!; Check(restored.Key.LocalPort == 443 && restored.Key.Local.Equals(remote) && restored.Key.Remote.Equals(ip));
                  Check(original.Skip(20).SequenceEqual(packet.Skip(20).Select((b,i)=>i is 2 or 3?original[(20)+i]:b)));
              } return Task.CompletedTask;
          });

          FlowKey Key(int port = 51000) => new(IPAddress.Loopback,port,IPAddress.Parse("198.51.100.1"),443);
          FlowRoute Select(FlowKey key, ProxyFailurePolicy policy = ProxyFailurePolicy.FAIL_OPEN_DIRECT) => new(key,RouteAction.PROXY,"fixture","fixture.exe",42,1,false){FailurePolicy=policy};

          foreach(var policy in Enum.GetValues<ProxyFailurePolicy>()) {
            await Test(policy+" source port collision policy",()=>{
              var tracker=new FlowTracker(enforceStrictCapacity:true);var first=Key();tracker.Observe(first,true,false,false,1,()=>Select(first),out _);var next=first with{Remote=IPAddress.Parse("198.51.100.2")};
              var route=tracker.Observe(next,true,false,false,1,()=>Select(next,policy),out _);Check(policy==ProxyFailurePolicy.STRICT_PROXY?route.Blocked&&route.Action==RouteAction.PROXY:!route.Blocked&&route.Action==RouteAction.DIRECT);
              Check(tracker.ByRelayPort(51000)?.Key==first);return Task.CompletedTask;
            });
            await Test(policy+" capacity policy",()=>{
              var tracker=new FlowTracker(1,enforceStrictCapacity:true);var first=Key();tracker.Observe(first,true,false,false,1,()=>Select(first),out _);var next=Key(51001);
              var route=tracker.Observe(next,true,false,false,1,()=>Select(next,policy),out _);Check(policy==ProxyFailurePolicy.STRICT_PROXY?route.Blocked:route.Action==RouteAction.DIRECT);
              Check(tracker.Statistics.ActiveFlows==1);return Task.CompletedTask;
            });
          }
          await Test("strict snapshot serialization and no default activation",()=>{
              var config=new RouterConfig{Rules=[new(){Process="fixture.exe",FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};var round=JsonSerializer.Deserialize<RouterConfig>(JsonSerializer.Serialize(config))!;
              Check(round.FailOpen&&new RuleSnapshot(round).Match("fixture.exe",null).FailurePolicy==ProxyFailurePolicy.STRICT_PROXY);
              var defaults=JsonSerializer.Serialize(new ProcessRule{Process="fixture.exe"});Check(!defaults.Contains("FailurePolicy")&&!JsonSerializer.Serialize(new RouterConfig()).Contains("CaptureIPv6"));return Task.CompletedTask;
          });

          await Test("unknown exact path rejects strict but process name remains usable",()=>{
              var config=new RouterConfig{Rules=[new(){Process="fixture.exe",Path=@"C:\Fixture\fixture.exe",FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};Check(new RuleEngine(config).Match("fixture.exe",null).Rule=="STRICT_PROXY_OWNER_PATH_UNKNOWN");
              config.Rules=[new(){Process="fixture.exe"}];Check(new RuleEngine(config).Match("fixture.exe",null).Action==RouteAction.PROXY);return Task.CompletedTask;
          });
          await Test("DNS consistency preserves exact numeric app target in CONNECT IPv4",async()=>{
              using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(8));var proxy=new TcpListener(IPAddress.Loopback,0);proxy.Start();
              try{foreach(var ip in new[]{"198.51.100.1","203.0.113.2"}){var authority=ip+":443";
                  var serve=Task.Run(async()=>{using var peer=await proxy.AcceptTcpClientAsync(deadline.Token);var header=await Header(peer.GetStream(),deadline.Token);Check(header.StartsWith("CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority));await peer.GetStream().WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),deadline.Token);});
                  using var client=await ConnectTunnel.OpenAsync(new(){ProxyHost="127.0.0.1",ProxyPort=((IPEndPoint)proxy.LocalEndpoint).Port},new(IPAddress.Parse(ip),443),_=>{},deadline.Token,policy:ProxyFailurePolicy.STRICT_PROXY);await serve;}
              }finally{proxy.Stop();}
          });
          await Test("strict rejection does not inflate DIRECT fallback health counter",()=>{
              var health=new DataplaneHealth();health.Upstream(false,false);Check(health.UpstreamFailOpenCount==0&&health.UpstreamStatus=="UNREACHABLE");health.Upstream(false,true);Check(health.UpstreamFailOpenCount==1);return Task.CompletedTask;
          });
          // V2 deliberately extends the old boundary to exclude the gateway and LAN.
          await Test("V2 local and VM control exclusions do not depend on DNS",()=>{
              foreach(var address in new[]{"127.0.0.1","127.20.3.4"})Check(RoutingBoundary.LocalControl(IPAddress.Parse(address)));
              Check(RoutingBoundary.LocalControl(IPAddress.Parse("192.168.170.134")));
              Check(!RoutingBoundary.LocalControl(IPAddress.Parse("198.51.100.1")));return Task.CompletedTask;
          });
          foreach(var response in new[]{"HTTP/1.1 407 Auth\r\n\r\n","HTTP/1.1 503 Busy\r\n\r\n","HTTP/2 200 OK\r\n\r\n","HTTP/1.1 2000 Invalid\r\n\r\n","HTTP/1.1 200 OK\r\nX: "+new string('x',8200),"HTTP/1.1 200 OK\r\n"})
            await Test("CONNECT rejects malformed or failed response "+response.Split('\r')[0],()=>ConnectResponse(response));
          await Test("CONNECT target injection rejected before writing",async()=>{
              using var memory=new MemoryStream();foreach(var host in new[]{"x\r\nCookie: secret","x\tfoo","x/path","[::1]",""}){
                try{await ConnectTunnel.NegotiateAsync(memory,host,443,CancellationToken.None);throw new Exception("Invalid target accepted");}catch(ArgumentException){Check(memory.Length==0);}
              }
          });
          foreach(var type in new[]{"refused","407","timeout"}) await Test("STRICT_PROXY "+type+" never dials direct target",()=>StrictFailure(type));
          await Test("IPv4 upstream failure preserves default fail-open",async()=>{
              using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(8));var target=new TcpListener(IPAddress.Loopback,0);target.Start();var unused=new TcpListener(IPAddress.Loopback,0);unused.Start();var port=((IPEndPoint)unused.LocalEndpoint).Port;unused.Stop();
              try{var accepted=target.AcceptTcpClientAsync(deadline.Token).AsTask();bool fallback=false;using var client=await ConnectTunnel.OpenAsync(new(){ProxyHost="127.0.0.1",ProxyPort=port},(IPEndPoint)target.LocalEndpoint,s=>fallback=s=="FAIL_OPEN_DIRECT",deadline.Token);using var peer=await accepted;Check(fallback&&client.Client.AddressFamily==AddressFamily.InterNetwork);}finally{target.Stop();}
          });
          await Test("TLS tunnel preserves encrypted payload with local in-memory certificate",async()=>{
              await using var fixture=await RelayFixture.Create();using var rsa=RSA.Create(2048);var request=new CertificateRequest("CN=fixture.local",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);using var generated=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddHours(1));
              // Windows Schannel needs a named temporary key. This generated test
              // certificate is not installed in any certificate store or trusted globally.
              using var certificate=new X509Certificate2(generated.Export(X509ContentType.Pfx), (string?)null, X509KeyStorageFlags.DefaultKeySet);
              using var client=new SslStream(fixture.App.GetStream(),false,(_,cert,_,_)=>cert is not null&&cert.GetCertHashString()==certificate.GetCertHashString());using var server=new SslStream(fixture.Peer.GetStream(),false);
              await Task.WhenAll(client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost="fixture.local"},fixture.Token),server.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificate=certificate},fixture.Token));
              var sent=RandomNumberGenerator.GetBytes(262144);var got=new byte[sent.Length];var read=server.ReadExactlyAsync(got,fixture.Token).AsTask();await client.WriteAsync(sent,fixture.Token);await read;Check(SHA256.HashData(sent).SequenceEqual(SHA256.HashData(got)));
              await server.WriteAsync("verified"u8.ToArray(),fixture.Token);var tail=new byte[8];await client.ReadExactlyAsync(tail,fixture.Token);Check(Encoding.ASCII.GetString(tail)=="verified");
          });
          await Test("WebSocket upgrade duplex frames close handshake through tunnel",async()=>{
              await using var f=await RelayFixture.Create();await f.App.GetStream().WriteAsync("GET /socket HTTP/1.1\r\nHost: fixture.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"u8.ToArray(),f.Token);await Header(f.Peer.GetStream(),f.Token);
              await f.Peer.GetStream().WriteAsync("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"u8.ToArray(),f.Token);await Header(f.App.GetStream(),f.Token);
              using var client=WebSocket.CreateFromStream(f.App.GetStream(),false,null,TimeSpan.FromSeconds(1));using var server=WebSocket.CreateFromStream(f.Peer.GetStream(),true,null,TimeSpan.FromSeconds(1));var bytes=new byte[256];
              for(int i=0;i<32;i++){var message=Encoding.UTF8.GetBytes("frame-"+i);await client.SendAsync(message,WebSocketMessageType.Text,true,f.Token);var received=await server.ReceiveAsync(bytes,f.Token);Check(bytes.AsSpan(0,received.Count).SequenceEqual(message));await server.SendAsync(message,WebSocketMessageType.Text,true,f.Token);received=await client.ReceiveAsync(bytes,f.Token);Check(received.EndOfMessage&&bytes.AsSpan(0,received.Count).SequenceEqual(message));await Task.Delay(10,f.Token);}
              await client.CloseOutputAsync(WebSocketCloseStatus.NormalClosure,"",f.Token);Check((await server.ReceiveAsync(bytes,f.Token)).MessageType==WebSocketMessageType.Close);await server.CloseOutputAsync(WebSocketCloseStatus.NormalClosure,"",f.Token);Check((await client.ReceiveAsync(bytes,f.Token)).MessageType==WebSocketMessageType.Close);
          });
          await Test("SSE incremental events and DONE survive idle gaps and EOF",async()=>{
              await using var f=await RelayFixture.Create(AddressFamily.InterNetwork);await f.Peer.GetStream().WriteAsync("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"u8.ToArray(),f.Token);await Header(f.App.GetStream(),f.Token);
              using var reader=new StreamReader(f.App.GetStream(),Encoding.UTF8,false,1024,true);
              for(int i=0;i<12;i++){await f.Peer.GetStream().WriteAsync(Encoding.UTF8.GetBytes($"data: {i}\n\n"),f.Token);Check(await reader.ReadLineAsync(f.Token)=="data: "+i);Check(await reader.ReadLineAsync(f.Token)=="");await Task.Delay(25,f.Token);}
              await f.Peer.GetStream().WriteAsync("data: [DONE]\n\n"u8.ToArray(),f.Token);f.Peer.Client.Shutdown(SocketShutdown.Send);Check(await reader.ReadLineAsync(f.Token)=="data: [DONE]");await reader.ReadLineAsync(f.Token);Check(await reader.ReadLineAsync(f.Token) is null);
              f.App.Client.Shutdown(SocketShutdown.Send);await f.Relay;
          });
          await Test("duplex backpressure and half-close preserve multi-megabyte reverse tail",async()=>{
              await using var f=await RelayFixture.Create();var appStream=f.App.GetStream();var peerStream=f.Peer.GetStream();var data=RandomNumberGenerator.GetBytes(2*1024*1024);var received=new byte[data.Length];var read=peerStream.ReadExactlyAsync(received,f.Token).AsTask();await appStream.WriteAsync(data,f.Token);await read;Check(data.SequenceEqual(received));f.App.Client.Shutdown(SocketShutdown.Send);Check(await peerStream.ReadAsync(new byte[1],f.Token)==0);
              var tail=RandomNumberGenerator.GetBytes(2*1024*1024);var got=new byte[tail.Length];read=appStream.ReadExactlyAsync(got,f.Token).AsTask();await peerStream.WriteAsync(tail,f.Token);f.Peer.Client.Shutdown(SocketShutdown.Send);await read;Check(tail.SequenceEqual(got));await f.Relay;
          });
          await Test("RST retains failing direction and original socket error metadata",async()=>{
              var folder=Path.Combine(Path.GetTempPath(),"MuseReset-"+Guid.NewGuid().ToString("N"));await using var d=new NetworkDiagnostics(new(folder));
              await using(var f=await RelayFixture.Create(diagnostics:d)){await f.App.GetStream().WriteAsync(new byte[1],f.Token);while(f.Peer.Available==0)await Task.Delay(10,f.Token);f.Peer.Client.LingerState=new LingerOption(true,0);f.Peer.Dispose();try{await f.Relay.WaitAsync(TimeSpan.FromSeconds(5));throw new Exception("RST succeeded");}catch(Exception ex)when(ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException){}
              var errors=d.Snapshot().Recent.Where(e=>e.Event.EndsWith("RELAY_FAILED")).ToArray();Console.WriteLine("RST_DIAGNOSTICS="+JsonSerializer.Serialize(errors));
              Check(errors.Any(e=>e.Event=="UPSTREAM_RELAY_FAILED"&&e.Error.StartsWith("SOCKET_")));}
              await d.DisposeAsync();Directory.Delete(folder,true);
          });
          await Test("concurrent IPv4 relay cancellation releases all sockets",async()=>{
              await Task.WhenAll(Enumerable.Range(0,24).Select(async i=>{await using var f=await RelayFixture.Create(AddressFamily.InterNetwork);var bytes=BitConverter.GetBytes(i);await f.App.GetStream().WriteAsync(bytes,f.Token);var got=new byte[4];await f.Peer.GetStream().ReadExactlyAsync(got,f.Token);Check(bytes.SequenceEqual(got));}));
          });
          await Test("Edge installed fallback manual validation and duplicates",()=>{
              var folder=Path.Combine(Path.GetTempPath(),"MuseEdge-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(folder);var edge=Path.Combine(folder,"msedge.exe");File.WriteAllBytes(edge,[0]);
              try{var list=ApplicationDiscovery.Discover([], [edge,edge]);Check(list.Length==1&&list[0].Pid==0&&list[0].Name=="msedge.exe");Check(ApplicationDiscovery.ValidExecutable(edge,"msedge.exe")&&!ApplicationDiscovery.ValidExecutable(edge,"chrome.exe")&&!ApplicationDiscovery.ValidExecutable(Path.Combine(folder,"gone.exe"),"gone.exe"));
                  list=ApplicationDiscovery.Discover([new("msedge.exe",edge,123)],[edge]);Check(list.Length==1&&list[0].Pid==123);new RouterConfig{Rules=[new(){Process="msedge.exe"},new(){Process="chrome.exe"}]}.Validate();}
              finally{Directory.Delete(folder,true);}return Task.CompletedTask;
          });
          await Test("IPv4 flow attribution policy runtime counts and redacted export",async()=>{
              var folder=Path.Combine(Path.GetTempPath(),"MuseV4Diag-"+Guid.NewGuid().ToString("N"));await using var d=new NetworkDiagnostics(new(folder));var key=Key();var route=Select(key,ProxyFailurePolicy.STRICT_PROXY);var connection=d.Begin(route);d.RouterStatus("HEALTHY",51000,2,"ONLINE_RECENT");
              await using(var observer=new NetworkObservation(d,()=>new[]{"fixture.exe"},()=>Array.Empty<ObservedSocket>(),TimeSpan.FromHours(1))){observer.Observe([new(42,"fixture.exe",key.Local.ToString(),key.LocalPort,key.Remote.ToString(),key.RemotePort,"TCP4","5")]);}
              Check(d.Snapshot().Recent.Any(e=>e.Event=="OS_OBSERVATION"&&e.ConnectionId==route.ConnectionId&&e.Outcome=="ROUTER_FLOW_CORRELATED"));Check(d.Snapshot().Recent.Any(e=>e.Event=="ROUTER_STATUS"&&e.ListenerPort==51000&&e.ActiveRelays==2));
              var report=d.ExportReport();Check(!report.Contains("198.51.100.1")&&report.Contains("STRICT_PROXY")&&report.Contains("dedicated DNS policy unsupported"));connection.Close("EOF");await d.DisposeAsync();Directory.Delete(folder,true);
          });
          await Test("strict resource rejection appears in failures without claiming fallback",async()=>{
              var folder=Path.Combine(Path.GetTempPath(),"MuseStrictReject-"+Guid.NewGuid().ToString("N"));await using var d=new NetworkDiagnostics(new(folder));
              var route=Select(Key(),ProxyFailurePolicy.STRICT_PROXY) with{Blocked=true,Rule="STRICT_PROXY_CAPACITY_REJECTED"};var c=d.Begin(route);c.Close("STRICT_PROXY_REJECTED");
              Check(d.Snapshot().Failures.Any(e=>e.ConnectionId==route.ConnectionId&&e.Outcome=="STRICT_PROXY_REJECTED")&&d.Snapshot().DirectFallbacks==0);await d.DisposeAsync();Directory.Delete(folder,true);
          });
          if(scopedRouting) foreach(var family in new[]{"4"}) await Test("owned-port IPv"+family+" STRICT_PROXY kernel capture lifecycle",()=>ScopedRouting(family));
        }
        Console.WriteLine($"REMEDIATION RESULT {passed}/{total}"); return (passed, total);
    }
    public static async Task<int> ChildAsync(string ready,string go,string result,string family)
    {
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(30));var ip=IPAddress.Loopback;
        try{using var app=new TcpClient(ip.AddressFamily);app.Client.Bind(new IPEndPoint(ip,0));await File.WriteAllTextAsync(ready+".tmp",((IPEndPoint)app.Client.LocalEndPoint!).Port.ToString());File.Move(ready+".tmp",ready);
            while(!File.Exists(go))await Task.Delay(25,deadline.Token);await app.ConnectAsync(ip,443,deadline.Token);var stream=app.GetStream();await stream.WriteAsync("scoped"u8.ToArray(),deadline.Token);var data=new byte[6];await stream.ReadExactlyAsync(data,deadline.Token);var ok=data.SequenceEqual("scoped"u8.ToArray());await File.WriteAllTextAsync(result,ok?"PASS":"FAIL");return ok?0:1;
        }catch(Exception ex){await File.WriteAllTextAsync(result,NetworkDiagnostics.ErrorCode(ex));return 1;}
    }
    private static async Task ScopedRouting(string family)
    {
        if(!Router.IsAdministrator)throw new UnauthorizedAccessException("Scoped kernel test needs elevation");
        var folder=Path.Combine(Path.GetTempPath(),"MuseScopedIPv"+family+"-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(folder);
        var ready=Path.Combine(folder,"ready");var go=Path.Combine(folder,"go");var result=Path.Combine(folder,"result");
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(35));var proxy=new TcpListener(IPAddress.Loopback,0);proxy.Start();
        var start=new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,CreateNoWindow=true};foreach(var arg in new[]{"--remediation-child",ready,go,result,family})start.ArgumentList.Add(arg);
        using var child=System.Diagnostics.Process.Start(start)!;
        try{
            while(!File.Exists(ready))await Task.Delay(25,deadline.Token);var source=int.Parse(await File.ReadAllTextAsync(ready,deadline.Token));
            await using var d=new NetworkDiagnostics(new(Path.Combine(folder,"diagnostics")));
            var config=new RouterConfig{ProxyHost="127.0.0.1",ProxyPort=((IPEndPoint)proxy.LocalEndpoint).Port,Rules=[new(){Process=Path.GetFileName(Environment.ProcessPath)!,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};
            await using var router=new Router(config,_=>{},[source],d);await router.StartAsync(deadline.Token);
            var serve=Task.Run(async()=>{using var peer=await proxy.AcceptTcpClientAsync(deadline.Token);var request=await Header(peer.GetStream(),deadline.Token);if(!request.StartsWith("CONNECT 127.0.0.1:443 HTTP/1.1"))throw new Exception("IPv4 authority mismatch");await peer.GetStream().WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),deadline.Token);var data=new byte[6];await peer.GetStream().ReadExactlyAsync(data,deadline.Token);await peer.GetStream().WriteAsync(data,deadline.Token);});
            await File.WriteAllTextAsync(go,"GO",deadline.Token);await child.WaitForExitAsync(deadline.Token);if(child.ExitCode!=0)throw new Exception("Scoped child failed: "+await File.ReadAllTextAsync(result));await serve;await router.StopAsync();await d.FlushAsync();
            var events=d.Snapshot().Recent; if(!events.Any(e=>e.Pid==child.Id&&e.Event=="HTTPS_CONNECT_RESULT"&&e.FailurePolicy=="STRICT_PROXY"&&e.Protocol=="TCP"+family)||d.Snapshot().DirectFallbacks!=0||router.ActiveSessions!=0||router.ListenerPort!=0||router.OpenCaptureHandles!=0)throw new Exception("Scoped capture evidence incomplete");
            await router.StartAsync(deadline.Token);await router.StopAsync();if(router.OpenCaptureHandles!=0)throw new Exception("Capture handle leaked after restart");
        }finally{proxy.Stop();if(!child.HasExited)await child.WaitForExitAsync();Directory.Delete(folder,true);}
    }
    internal static async Task<string> Header(Stream stream, CancellationToken token)
    {
        var bytes = new List<byte>(); var one = new byte[1];
        while (bytes.Count < 8192) { await stream.ReadExactlyAsync(one, token); bytes.Add(one[0]); if (bytes.Count >= 4 && bytes.TakeLast(4).SequenceEqual(new byte[] {13,10,13,10})) return Encoding.ASCII.GetString(bytes.ToArray()); }
        throw new IOException("Fixture header limit");
    }
    private static byte[] Packet(IPAddress local, IPAddress remote, int localPort=51000,int remotePort=443)
    {
        const int offset=20;var data=new byte[40];data[0]=0x45;data[9]=6;data[8]=64;BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(2),(ushort)data.Length);
        local.GetAddressBytes().CopyTo(data,12);remote.GetAddressBytes().CopyTo(data,16);BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(offset),(ushort)localPort);BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(offset+2),(ushort)remotePort);data[offset+12]=0x50;data[offset+13]=2;return data;
    }
    private static async Task ConnectResponse(string response)
    {
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(5));var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
        try{var serve=Task.Run(async()=>{using var peer=await listener.AcceptTcpClientAsync(deadline.Token);await Header(peer.GetStream(),deadline.Token);await peer.GetStream().WriteAsync(Encoding.ASCII.GetBytes(response),deadline.Token);});using var client=new TcpClient();await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint,deadline.Token);
            try{await ConnectTunnel.NegotiateAsync(client.GetStream(),"fixture.local",443,deadline.Token);throw new Exception("Rejected response accepted");}catch(IOException){}await serve;}
        finally{listener.Stop();}
    }
    private static async Task StrictFailure(string type)
    {
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(9));var proxy=new TcpListener(IPAddress.Loopback,0);var direct=new TcpListener(IPAddress.Loopback,0);proxy.Start();direct.Start();var port=((IPEndPoint)proxy.LocalEndpoint).Port;
        Task serve=Task.CompletedTask;if(type=="refused")proxy.Stop();else serve=Task.Run(async()=>{using var peer=await proxy.AcceptTcpClientAsync(deadline.Token);await Header(peer.GetStream(),deadline.Token);if(type=="407")await peer.GetStream().WriteAsync("HTTP/1.1 407 Denied\r\n\r\n"u8.ToArray(),deadline.Token);else await peer.GetStream().ReadAsync(new byte[1],deadline.Token);});
        var statuses=new List<string>();try{try{using var connection=await ConnectTunnel.OpenAsync(new(){ProxyHost="127.0.0.1",ProxyPort=port},(IPEndPoint)direct.LocalEndpoint,statuses.Add,deadline.Token,policy:ProxyFailurePolicy.STRICT_PROXY);throw new Exception("Strict proxy succeeded");}catch(Exception ex)when(ex is IOException or SocketException or OperationCanceledException){}
            if(!statuses.Contains("STRICT_PROXY_REJECTED")||statuses.Contains("FAIL_OPEN_DIRECT")||direct.Pending())throw new Exception("Strict policy leaked direct connection");await serve;}
        finally{proxy.Stop();direct.Stop();}
    }
    private sealed class RelayFixture : IAsyncDisposable
    {
        private readonly CancellationTokenSource stop=new(TimeSpan.FromSeconds(20));
        public CancellationToken Token=>stop.Token;
        public TcpClient App=null!,Peer=null!,Inbound=null!,Outbound=null!;public Task Relay=Task.CompletedTask;
        public static async Task<RelayFixture> Create(AddressFamily family=AddressFamily.InterNetwork,NetworkDiagnostics? diagnostics=null)
        {
            var f=new RelayFixture();var address=IPAddress.Loopback;
            var left=new TcpListener(address,0);var proxy=new TcpListener(IPAddress.Loopback,0);left.Start();proxy.Start();
            try{f.App=new(family);await f.App.ConnectAsync((IPEndPoint)left.LocalEndpoint,f.Token);f.Inbound=await left.AcceptTcpClientAsync(f.Token);
                var negotiate=Task.Run(async()=>{f.Peer=await proxy.AcceptTcpClientAsync(f.Token);await Header(f.Peer.GetStream(),f.Token);await f.Peer.GetStream().WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),f.Token);});
                f.Outbound=await ConnectTunnel.OpenAsync(new(){ProxyHost="127.0.0.1",ProxyPort=((IPEndPoint)proxy.LocalEndpoint).Port},new(address,443),_=>{},f.Token,policy:ProxyFailurePolicy.STRICT_PROXY);await negotiate;
                var local=(IPEndPoint)f.App.Client.LocalEndPoint!;var c=diagnostics?.Begin(Guid.NewGuid().ToString("N"),"fixture.exe",42,new(local.Address,local.Port,address,443),"PROXY");
                f.Relay=ConnectTunnel.RelayAsync(f.Inbound,f.Outbound,f.Token,diagnostics:c);return f;
            }catch{await f.DisposeAsync();throw;}finally{left.Stop();proxy.Stop();}
        }
        public async ValueTask DisposeAsync(){await stop.CancelAsync();App?.Dispose();Peer?.Dispose();Inbound?.Dispose();Outbound?.Dispose();try{await Relay.WaitAsync(TimeSpan.FromSeconds(5));}catch{}stop.Dispose();}
    }
}



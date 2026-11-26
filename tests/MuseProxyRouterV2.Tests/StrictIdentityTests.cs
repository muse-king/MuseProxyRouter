using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using MuseProxyRouterV2.Core;
using MuseProxyRouterV2.Core.Capture;

internal static class StrictIdentityTests
{
    private static readonly FlowKey Key=new(IPAddress.Parse("192.0.2.1"),42001,IPAddress.Parse("198.51.100.2"),443);
    private static VerifiedProcessIdentity Chrome=new(100,1000,@"C:\Fixture\chrome.exe");
    private static VerifiedProcessIdentity Edge=new(101,1001,@"C:\Fixture\msedge.exe");
    private static VerifiedProcessIdentity Other=new(102,1002,@"C:\Fixture\other.exe");
    private static RouterConfig Config()=>new(){Rules=[new(){Process="chrome.exe",Path=Chrome.Path,Line=(GatewayLine)3,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY},new(){Process="msedge.exe",Path=Edge.Path,Line=(GatewayLine)4,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};
    private static void Check(bool value){if(!value)throw new InvalidOperationException("Assertion failed");}
    private static FlowRoute Resolve(Func<FlowKey,VerifiedProcessIdentity> lookup,FlowKey? key=null,VerifiedProcessIdentity[]? controls=null,RouterConfig? config=null)=>
        ProcessRouting.Resolve(key??Key,1,lookup,new RuleEngine(config??Config()).Match,controls??[]);
    private static async Task Until(Func<bool> condition){using var timeout=new CancellationTokenSource(5000);while(!condition())await Task.Delay(5,timeout.Token);}
    internal sealed class Capture : IPacketCapture
    {
        private readonly BlockingCollection<byte[]> queue=new();
        public readonly ConcurrentQueue<byte[]> Sent=new();
        private int open=1;public bool IsOpen=>Volatile.Read(ref open)==1;
        public void Push(byte[] bytes)=>queue.Add(bytes);
        public uint Receive(byte[] bytes,byte[] address){var data=queue.Take();if(data.Length==0)throw new Win32Exception(995);data.CopyTo(bytes,0);return (uint)data.Length;}
        public void Send(byte[] bytes,uint length,byte[] address)=>Sent.Enqueue(bytes.AsSpan(0,(int)length).ToArray());
        public void Checksums(byte[] bytes,uint length,byte[] address){}
        public void Shutdown()=>queue.Add([]);
        public void Dispose(){if(Interlocked.Exchange(ref open,0)==1)queue.Add([]);}
    }
    private sealed class Fixture : IAsyncDisposable
    {
        public readonly Capture Capture=new();public readonly NetworkDiagnostics Diagnostics=new(new(Path.Combine(Path.GetTempPath(),"MuseStrict-"+Guid.NewGuid().ToString("N"))));
        public readonly Router Router;
        public Fixture(Func<FlowKey,VerifiedProcessIdentity> lookup,FlowKey[]? snapshot=null,RouterConfig? config=null)=>Router=new(config??Config(),_=>{},null,Diagnostics,new RouterRuntime{RequiresAdministrator=false,Identify=lookup,Snapshot=()=>snapshot??[],OpenCapture=_=>Capture});
        public bool Has(string rule)=>Diagnostics.Snapshot().Recent.Any(e=>e.Rule==rule||e.Event==rule||e.Outcome==rule);
        public async ValueTask DisposeAsync(){await Router.DisposeAsync();await Diagnostics.DisposeAsync();}
    }
    private static byte[] Packet(FlowKey key,byte flags=2,uint sequence=1)
    {
        var b=new byte[40];b[0]=0x45;b[9]=6;b[8]=64;b[32]=0x50;b[33]=flags;
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2),40);key.Local.GetAddressBytes().CopyTo(b,12);key.Remote.GetAddressBytes().CopyTo(b,16);
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(20),(ushort)key.LocalPort);BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(22),(ushort)key.RemotePort);BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(24),sequence);return b;
    }
    public static async Task<int> RunAsync(bool socketFree = false)
    {
        var passed=0;var total=0;
        async Task Test(string name,Func<Task> test){total++;try{await test();passed++;Console.WriteLine("PASS STRICT "+name);}catch(Exception e){Console.WriteLine("FAIL STRICT "+name+": "+e);}}
        Task Sync(Action action){action();return Task.CompletedTask;}
        await Test("Chrome line3 and Edge line4 retain STRICT",()=>Sync(()=>{
            var a=Resolve(_=>Chrome);var b=Resolve(_=>Edge);Check(a.Line==(GatewayLine)3&&b.Line==(GatewayLine)4&&a.Rule=="STRICT_PROXY"&&b.Rule=="STRICT_PROXY"&&a.FailurePolicy==ProxyFailurePolicy.STRICT_PROXY&&b.FailurePolicy==ProxyFailurePolicy.STRICT_PROXY);
        }));
        await Test("known unconfigured and explicit DIRECT remain direct",()=>Sync(()=>{
            var a=Resolve(_=>Other);Check(a.Action==RouteAction.DIRECT&&a.Rule=="KNOWN_UNCONFIGURED_DIRECT");
            var c=Config();c.Rules.Add(new(){Process=Other.Process,Path=Other.Path,Action=RouteAction.DIRECT});Check(Resolve(_=>Other,config:c).Rule=="KNOWN_CONFIGURED_DIRECT");
        }));
        await Test("unknown exceptions exhaust exactly three attempts without direct",()=>Sync(()=>{
            foreach(var e in new Exception[]{new Win32Exception(5),new InvalidOperationException(),new ArgumentException(),new IOException(),new UnauthorizedAccessException()}){
                var calls=0;var r=Resolve(_=>{calls++;throw e;});Check(calls==3&&r.Blocked&&r.Action==RouteAction.PROXY&&r.Rule=="UNKNOWN_REJECTED");
            }
        }));
        await Test("bounded retry can recover a verified owner",()=>Sync(()=>{var n=0;var r=Resolve(_=>++n<3?throw new Win32Exception(5):Other);Check(n==3&&r.Action==RouteAction.DIRECT&&r.Rule=="KNOWN_UNCONFIGURED_DIRECT");}));
        await Test("missing path, PID or birth cannot become unconfigured direct",()=>Sync(()=>{
            foreach(var i in new[]{Other with{Path=""},Other with{Pid=0},Other with{CreationTime=0}})Check(Resolve(_=>i).Blocked);
        }));
        await Test("PID reuse, owner change, exit and image change are rejected",()=>Sync(()=>{
            foreach(var mode in new[]{"reuse","owner","exit","image"}){
                var reads=0;var owners=0;var rejected=false;
                try {Native.VerifyIdentity(Key,_=>mode=="owner"&&++owners==2?101:100,_=>{
                    if(++reads==1)return Chrome;
                    if(mode=="exit")throw new InvalidOperationException("exited");
                    return mode=="image"?Chrome with{Path=@"C:\Other\chrome.exe"}:Chrome with{CreationTime=2000};
                });}catch(InvalidOperationException){rejected=true;}Check(rejected);
            }
        }));
        await Test("private target does not bypass a STRICT application",()=>Sync(()=>{
            foreach(var ip in new[]{"192.168.170.132","10.0.0.1","172.16.0.2","169.254.1.1"})Check(Resolve(_=>Chrome,Key with{Remote=IPAddress.Parse(ip)}).Rule=="STRICT_PROXY");
        }));
        await Test("unknown cannot use self, proxy endpoint or system-name exemptions",()=>Sync(()=>{
            Check(Resolve(_=>throw new Win32Exception(5),Key with{Remote=IPAddress.Loopback}).Blocked);
            foreach(var name in new[]{"xray.exe","MuseProxyRouterV2.exe","sing-box.exe","Veee.exe","svchost.exe"}){
                var id=new VerifiedProcessIdentity(120,2000,@"C:\Untrusted\"+name);var config=new RouterConfig{Rules=[new(){Process=name,Path=id.Path,Line=(GatewayLine)3,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};
                Check(Resolve(_=>id,config:config).Action==RouteAction.PROXY);
            }
        }));
        await Test("verified control requires exact PID birth and path",()=>Sync(()=>{
            var id=new VerifiedProcessIdentity(300,4000,@"C:\Owned\xray.exe");var config=new RouterConfig{Rules=[new(){Process=id.Process,Path=id.Path,Line=(GatewayLine)3,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};
            Check(Resolve(_=>id,controls:[id],config:config).Rule=="VERIFIED_CONTROL_DIRECT");
            Check(Resolve(_=>id with{CreationTime=4001},controls:[id],config:config).Action==RouteAction.PROXY);
            Check(Resolve(_=>id with{Pid=301},controls:[id],config:config).Action==RouteAction.PROXY);
        }));
        await Test("verified installed Veee remains direct even with a proxy rule",()=>Sync(()=>{
            var path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),"Veee","Veee.exe");
            var id=new VerifiedProcessIdentity(400,5000,path);var config=new RouterConfig{Rules=[new(){Process=id.Process,Path=path,Line=(GatewayLine)3,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};
            Check(Resolve(_=>id,config:config).Rule=="VERIFIED_CONTROL_DIRECT");
        }));
        if (!socketFree) {
        await Test("native ownership verification on a real loopback socket",async()=>{
            var server=new TcpListener(IPAddress.Loopback,0);server.Start();using var timeout=new CancellationTokenSource(3000);
            try{using var c=new TcpClient(AddressFamily.InterNetwork);await c.ConnectAsync((IPEndPoint)server.LocalEndpoint,timeout.Token);using var peer=await server.AcceptTcpClientAsync(timeout.Token);
                var local=(IPEndPoint)c.Client.LocalEndPoint!;var remote=(IPEndPoint)c.Client.RemoteEndPoint!;var id=Native.Identity(new(local.Address,local.Port,remote.Address,remote.Port));
                using var current=System.Diagnostics.Process.GetCurrentProcess();
                Check(id.Valid&&id.Pid==Environment.ProcessId&&id.CreationTime==current.StartTime.ToUniversalTime().ToFileTimeUtc()&&string.Equals(id.Path,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase));
            }finally{server.Stop();}
        });
        await Test("packet path drops unknown and keeps Router accepting known direct",async()=>{
            var calls=0;await using var f=new Fixture(k=>k.LocalPort==Key.LocalPort?CountUnknown():Other);
            VerifiedProcessIdentity CountUnknown(){Interlocked.Increment(ref calls);throw new Win32Exception(5);}
            await f.Router.StartAsync();f.Capture.Push(Packet(Key));await Until(()=>f.Has("UNKNOWN_REJECTED"));
            Check(calls==3&&f.Capture.Sent.IsEmpty&&f.Router.Running&&f.Diagnostics.LastCoreFault is null);
            f.Capture.Push(Packet(Key with{LocalPort=42002}));await Until(()=>f.Capture.Sent.Count==1);
            Check(f.Has("KNOWN_UNCONFIGURED_DIRECT")&&f.Router.Running);
        });
        await Test("packet path redirects STRICT rather than emitting original target",async()=>{
            await using var f=new Fixture(_=>Chrome);await f.Router.StartAsync();f.Capture.Push(Packet(Key));await Until(()=>f.Capture.Sent.Count==1);
            Check(BinaryPrimitives.ReadUInt16BigEndian(f.Capture.Sent.Single().AsSpan(22))==f.Router.ListenerPort&&f.Has("STRICT_PROXY"));
        });
        }
        await Test("midstream unknown and STRICT cannot use existing bypass",()=>Sync(()=>{
            foreach(var who in new[]{Chrome,(VerifiedProcessIdentity?)null}){
                var tracker=new FlowTracker(enforceStrictCapacity:true);
                var r=tracker.Observe(Key,false,true,false,5,()=>Resolve(_=>who??throw new Win32Exception(5)),out _);
                Check(r.Blocked&&r.Action==RouteAction.PROXY);
            }
            var known=new FlowTracker(enforceStrictCapacity:true).Observe(Key,false,true,false,5,()=>Resolve(_=>Other),out _);Check(known.Action==RouteAction.DIRECT&&!known.Blocked);
        }));
        await Test("startup snapshot does not prove unknown or STRICT may go direct",()=>Sync(()=>{
            foreach(var who in new[]{Chrome,(VerifiedProcessIdentity?)null}){
                var tracker=new FlowTracker(enforceStrictCapacity:true);tracker.Preserve([Key],k=>Resolve(_=>who??throw new Win32Exception(5),k));
                var r=tracker.Observe(Key,false,true,false,5,()=>throw new Exception("cached"),out _);Check(r.Blocked);
            }
        }));
        await Test("same sequence new SYN revalidates lifetime instead of stale DIRECT",()=>Sync(()=>{
            var tracker=new FlowTracker(enforceStrictCapacity:true);tracker.Observe(Key,true,false,false,1,()=>Resolve(_=>Other),out _);
            var r=tracker.Observe(Key,true,false,false,1,()=>Resolve(_=>throw new Win32Exception(5)),out _);Check(r.Blocked&&r.Rule=="UNKNOWN_REJECTED");
        }));
        await Test("retired direct and unclassified snapshots cannot prove ownership",()=>Sync(()=>{
            var tracker=new FlowTracker(enforceStrictCapacity:true);var old=tracker.Observe(Key,true,false,false,1,()=>Resolve(_=>Other),out _);tracker.Closed(old);
            Check(tracker.Observe(Key,false,true,false,2,()=>Resolve(_=>throw new Win32Exception(5)),out _).Blocked);
            var snapshot=new FlowTracker(enforceStrictCapacity:true);snapshot.Preserve([Key]);Check(snapshot.Observe(Key,false,true,false,2,()=>throw new Exception("cached"),out _).Blocked);
        }));
        await Test("capacity and port collisions cannot demote STRICT or unknown",()=>Sync(()=>{
            foreach(var who in new[]{Chrome,(VerifiedProcessIdentity?)null}){
                var tracker=new FlowTracker(capacity:1,enforceStrictCapacity:true);tracker.Observe(Key,true,false,false,1,()=>Resolve(_=>Other),out _);
                var r=tracker.Observe(Key with{LocalPort=42003},true,false,false,1,()=>Resolve(_=>who??throw new Win32Exception(5),Key with{LocalPort=42003}),out _);Check(r.Blocked&&r.Action==RouteAction.PROXY);
            }
            var t=new FlowTracker(enforceStrictCapacity:true);t.Observe(Key,true,false,false,1,()=>Resolve(_=>Chrome),out _);
            var collision=t.Observe(Key with{RemotePort=80},true,false,false,1,()=>Resolve(_=>Edge,Key with{RemotePort=80}),out _);Check(collision.Blocked);
        }));
        if (!socketFree)
            foreach(var unavailable in new[]{3,4})await Test("live loopback A/B selection and unavailable line "+unavailable+" cannot leak or affect other line",()=>DualRelays(unavailable));
        Console.WriteLine($"STRICT_RESULT {passed}/{total}; Capture={(socketFree ? "NONE" : "FAKE")}; Network={(socketFree ? "NONE" : "LOOPBACK_ONLY")}; ProductionTouched=NO");return passed==total?0:1;
    }
    private sealed class Proxy : IAsyncDisposable
    {
        private readonly TcpListener listener=new(IPAddress.Loopback,0);
        private readonly CancellationTokenSource cancel=new();private readonly ConcurrentBag<Task> sessions=[];private readonly Task loop;
        public readonly int Port;public int Accepted;
        public Proxy(byte tag){listener.Start();Port=((IPEndPoint)listener.LocalEndpoint).Port;loop=Task.Run(async()=>{
            try{while(!cancel.IsCancellationRequested){var peer=await listener.AcceptTcpClientAsync(cancel.Token);Interlocked.Increment(ref Accepted);sessions.Add(Serve(peer,tag));}}
            catch(Exception e)when(e is SocketException or OperationCanceledException or ObjectDisposedException){}
        });}
        private async Task Serve(TcpClient peer,byte tag){using(peer){try{var stream=peer.GetStream();var b=new byte[1];var header=new List<byte>();
            do{await stream.ReadExactlyAsync(b,cancel.Token);header.Add(b[0]);}while(header.Count<4||!header.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray()));
            await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),cancel.Token);await stream.ReadExactlyAsync(new byte[4],cancel.Token);await stream.WriteAsync(new[]{tag},cancel.Token);
        }catch(Exception e)when(e is IOException or SocketException or OperationCanceledException){}}}
        public void Stop()=>listener.Stop();
        public async ValueTask DisposeAsync(){await cancel.CancelAsync();listener.Stop();await loop;await Task.WhenAll(sessions);cancel.Dispose();}
    }
    private static async Task DualRelays(int unavailable)
    {
        await using var a=new Proxy((byte)'A');await using var b=new Proxy((byte)'B');
        var direct=new TcpListener(IPAddress.Loopback,0);direct.Start();
        try{
            var config=Config();config.GatewayEndpoints=new(){[(GatewayLine)3]=a.Port,[(GatewayLine)4]=b.Port};
            await using var f=new Fixture(_=>throw new Exception("packet lookup not used"),config:config);await f.Router.StartAsync();
            async Task<byte?> Request(VerifiedProcessIdentity identity){
                using var limit=new CancellationTokenSource(2500);using var client=new TcpClient(AddressFamily.InterNetwork);client.Client.Bind(new IPEndPoint(IPAddress.Loopback,0));
                var key=new FlowKey(IPAddress.Loopback,((IPEndPoint)client.Client.LocalEndPoint!).Port,IPAddress.Loopback,((IPEndPoint)direct.LocalEndpoint).Port);
                var route=ProcessRouting.Resolve(key,1,_=>identity,new RuleEngine(config).Match,[]);
                var tracker=(FlowTracker)typeof(Router).GetField("tracker",BindingFlags.Instance|BindingFlags.NonPublic)!.GetValue(f.Router)!;
                tracker.Observe(key,true,false,false,1,()=>route,out _);
                await client.ConnectAsync(IPAddress.Loopback,f.Router.ListenerPort,limit.Token);
                try{await client.GetStream().WriteAsync("ping"u8.ToArray(),limit.Token);var data=new byte[1];return await client.GetStream().ReadAsync(data,limit.Token)==1?data[0]:null;}
                catch(IOException){return null;}
            }
            Check(await Request(Chrome)==(byte)'A'&&await Request(Edge)==(byte)'B');
            (unavailable==3?a:b).Stop();
            Check(await Request(unavailable==3?Chrome:Edge) is null);
            Check(await Request(unavailable==3?Edge:Chrome)==(byte)(unavailable==3?'B':'A'));
            Check(!direct.Pending()&&f.Diagnostics.Snapshot().DirectFallbacks==0&&f.Router.Running&&f.Diagnostics.LastCoreFault is null);
        }finally{direct.Stop();}
    }
}

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using MuseProxyRouterV2.Core;
using MuseProxyRouterV2.Core.Capture;

// All captures are in-memory fakes; listeners and clients are loopback/ephemeral.
// No driver, production configuration, Xray, gateway or external network access.
internal static class AcceptRecoveryTests
{
    private sealed class Fixture : IAsyncDisposable
    {
        public readonly NetworkDiagnostics Diagnostics = new(new(Path.Combine(Path.GetTempPath(), "MuseAccept-" + Guid.NewGuid().ToString("N"))));
        public readonly List<P0Tests.Capture> Captures = [];
        public readonly Router Router;
        public Fixture(Func<TcpListener, CancellationToken, ValueTask<TcpClient>> accept, RouterConfig? config = null)
        {
            Router = new(config ?? new RouterConfig(), _ => { }, null, Diagnostics, new RouterRuntime {
                RequiresAdministrator = false, Snapshot = () => [], Accept = accept,
                OpenCapture = _ => { var c = new P0Tests.Capture(); Captures.Add(c); return c; },
                ShutdownTimeout = TimeSpan.FromSeconds(3)
            });
        }
        public bool Event(string name) => Diagnostics.Snapshot().Recent.Any(e => e.Event == name);
        public async ValueTask DisposeAsync() { await Router.DisposeAsync(); await Diagnostics.DisposeAsync(); }
    }
    private static void Check(bool value) { if (!value) throw new InvalidOperationException("Assertion failed"); }
    private static async Task Until(Func<bool> condition)
    {
        using var deadline = new CancellationTokenSource(5000);
        while (!condition()) await Task.Delay(5, deadline.Token);
    }
    private static void PortReleased(int port)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.ExclusiveAddressUse = true; socket.Bind(new IPEndPoint(IPAddress.Loopback, port));
    }
    public static async Task<int> RunAsync()
    {
        var passed = 0; var total = 0;
        async Task Test(string name, Func<Task> run)
        {
            total++;
            try { await run(); passed++; Console.WriteLine("PASS ACCEPT " + name); }
            catch (Exception error) { Console.WriteLine("FAIL ACCEPT " + name + ": " + error); }
        }
        await Test("single 10054 keeps same capture/listener and accepts next real connection", async () => {
            var calls = 0;
            await using var f = new Fixture((l,t) => Interlocked.Increment(ref calls) == 1
                ? ValueTask.FromException<TcpClient>(new SocketException(10054)) : l.AcceptTcpClientAsync(t));
            await f.Router.StartAsync(); var port = f.Router.ListenerPort;
            await Until(() => calls >= 2);
            using var client = new TcpClient(); await client.ConnectAsync(IPAddress.Loopback, port);
            await Until(() => f.Event("ACCEPT_RECOVERED"));
            Check(f.Router.Running && f.Router.State == DataplaneState.HEALTHY && f.Router.ListenerPort == port &&
                f.Captures.Count == 1 && f.Captures[0].IsOpen && f.Diagnostics.LastCoreFault is null);
            var retry = f.Diagnostics.Snapshot().Recent.Single(e => e.Event == "ACCEPT_RETRY");
            Check(retry.Error == "SOCKET_ConnectionReset_10054" && retry.Outcome.Contains("Listening=True") && retry.Outcome.Contains("BackoffMs=50"));
        });
        await Test("Accept reset preserves an already forwarding STRICT relay", async () => {
            var proxy=new TcpListener(IPAddress.Loopback,0);proxy.Start();
            using var deadline=new CancellationTokenSource(5000);
            try {
                var serving=Task.Run(async()=>{
                    using var peer=await proxy.AcceptTcpClientAsync(deadline.Token);var stream=peer.GetStream();
                    var one=new byte[1];var header=new List<byte>();
                    do {await stream.ReadExactlyAsync(one,deadline.Token);header.Add(one[0]);} while(header.Count<4 || !header.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray()));
                    await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),deadline.Token);
                    for(var i=0;i<2;i++){var data=new byte[4];await stream.ReadExactlyAsync(data,deadline.Token);await stream.WriteAsync(data,deadline.Token);}
                });
                var reset=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);var calls=0;
                async ValueTask<TcpClient> Accept(TcpListener l,CancellationToken t) {
                    if(Interlocked.Increment(ref calls)==2){await reset.Task.WaitAsync(t);throw new SocketException(10054);}
                    return await l.AcceptTcpClientAsync(t);
                }
                await using var f=new Fixture(Accept,new(){ProxyHost="127.0.0.1",ProxyPort=((IPEndPoint)proxy.LocalEndpoint).Port});
                await f.Router.StartAsync();using var client=new TcpClient(AddressFamily.InterNetwork);client.Client.Bind(new IPEndPoint(IPAddress.Loopback,0));
                var key=new FlowKey(IPAddress.Loopback,((IPEndPoint)client.Client.LocalEndPoint!).Port,IPAddress.Loopback,443);
                var tracker=(FlowTracker)typeof(Router).GetField("tracker",BindingFlags.Instance|BindingFlags.NonPublic)!.GetValue(f.Router)!;
                tracker.Observe(key,true,false,false,1,()=>new(key,RouteAction.PROXY,"fixture","fixture.exe",1,1,false){FailurePolicy=ProxyFailurePolicy.STRICT_PROXY},out _);
                await client.ConnectAsync(IPAddress.Loopback,f.Router.ListenerPort,deadline.Token);
                async Task Ping(){await client.GetStream().WriteAsync("ping"u8.ToArray(),deadline.Token);var b=new byte[4];await client.GetStream().ReadExactlyAsync(b,deadline.Token);Check(b.SequenceEqual("ping"u8.ToArray()));}
                await Ping();reset.SetResult();await Until(()=>calls>=3);await Ping();await serving;
                Check(f.Router.Running && f.Diagnostics.LastCoreFault is null && f.Event("ACCEPT_RETRY") && f.Diagnostics.Snapshot().DirectFallbacks==0);
            } finally {proxy.Stop();}
        });
        await Test("repeated resets have bounded exponential backoff then FAULTED", async () => {
            var calls = 0; var watch = Stopwatch.StartNew();
            await using var f = new Fixture((_,_) => { Interlocked.Increment(ref calls); return ValueTask.FromException<TcpClient>(new SocketException(10054)); });
            await f.Router.StartAsync(); await Until(() => f.Router.State == DataplaneState.FAULTED && f.Router.OpenCaptureHandles == 0);
            Check(calls == 5 && watch.ElapsedMilliseconds >= 700 && watch.ElapsedMilliseconds < 4000 && f.Captures.Count == 1);
            Check(f.Diagnostics.Snapshot().Recent.Count(e => e.Event == "ACCEPT_RETRY") == 4 && f.Event("ACCEPT_RETRY_REFUSED"));
            Check(f.Diagnostics.LastCoreFault?.Error == "SOCKET_ConnectionReset_10054");
            await Task.Delay(80); Check(calls == 5);
        });
        await Test("success resets consecutive error budget", async () => {
            var calls = 0;
            await using var f = new Fixture((l,t) => Interlocked.Increment(ref calls) % 2 == 1
                ? ValueTask.FromException<TcpClient>(new SocketException(10054)) : l.AcceptTcpClientAsync(t));
            await f.Router.StartAsync();
            for (var n = 1; n <= 6; n++) {
                await Until(() => calls >= n * 2);
                using var c = new TcpClient(); await c.ConnectAsync(IPAddress.Loopback, f.Router.ListenerPort);
                await Until(() => f.Diagnostics.Snapshot().Recent.Count(e => e.Event == "ACCEPT_RECOVERED") >= n);
            }
            Check(f.Router.Running && f.Diagnostics.LastCoreFault is null);
            Check(f.Diagnostics.Snapshot().Recent.Where(e => e.Event == "ACCEPT_RETRY").All(e => e.Outcome.Contains("Consecutive=1")));
        });
        await Test("listener stopped before reset is never retried", async () => {
            var calls = 0;
            await using var f = new Fixture((l,_) => { Interlocked.Increment(ref calls); l.Stop(); return ValueTask.FromException<TcpClient>(new SocketException(10054)); });
            await f.Router.StartAsync(); await Until(() => f.Router.State == DataplaneState.FAULTED && f.Router.OpenCaptureHandles == 0);
            Check(calls == 1 && !f.Event("ACCEPT_RETRY") && f.Event("ACCEPT_RETRY_REFUSED"));
        });
        await Test("listener closed during backoff faults before next accept", async () => {
            var calls = 0; TcpListener? listener = null;
            await using var f = new Fixture((l,_) => { listener=l; Interlocked.Increment(ref calls); return ValueTask.FromException<TcpClient>(new SocketException(10054)); });
            await f.Router.StartAsync(); await Until(() => f.Event("ACCEPT_RETRY")); listener!.Stop();
            await Until(() => f.Router.State == DataplaneState.FAULTED && f.Diagnostics.LastCoreFault is not null);
            Check(calls == 1 && f.Event("ACCEPT_RETRY_REFUSED"));
        });
        foreach (var code in new[] { 10053, 10022, 10038, 10024 }) {
            await Test("unclassified socket error remains fatal " + code, async () => {
                await using var f = new Fixture((_,_) => ValueTask.FromException<TcpClient>(new SocketException(code)));
                await f.Router.StartAsync(); await Until(() => f.Router.State == DataplaneState.FAULTED);
                Check(!f.Event("ACCEPT_RETRY") && f.Diagnostics.LastCoreFault?.Worker == CoreWorker.Listener);
            });
        }
        await Test("manual Stop cancels backoff and releases port without core fault", async () => {
            await using var f = new Fixture((_,_) => ValueTask.FromException<TcpClient>(new SocketException(10054)));
            await f.Router.StartAsync(); var port = f.Router.ListenerPort; await f.Router.StopAsync();
            Check(f.Router.State == DataplaneState.STOPPED && f.Router.ActiveSessions == 0 && f.Router.OpenCaptureHandles == 0 && f.Diagnostics.LastCoreFault is null);
            PortReleased(port);
        });
        await Test("fault cleanup and manual restart retain one generation only", async () => {
            var broken = true;
            await using var f = new Fixture((l,t) => broken ? ValueTask.FromException<TcpClient>(new SocketException(10022)) : l.AcceptTcpClientAsync(t));
            await f.Router.StartAsync(); var failedPort = f.Router.ListenerPort;
            await Until(() => f.Router.State == DataplaneState.FAULTED);
            var rejected = false; try { await f.Router.StartAsync(); } catch (InvalidOperationException) { rejected=true; }
            Check(rejected); await f.Router.StopAsync(); if (failedPort != 0) PortReleased(failedPort);
            broken=false; await f.Router.StartAsync(); Check(f.Router.State == DataplaneState.HEALTHY && f.Captures.Count == 2 && !f.Captures[0].IsOpen);
            var port=f.Router.ListenerPort; await f.Router.StopAsync(); PortReleased(port);
            Check(f.Router.Flows.ActiveFlows == 0 && f.Router.ActiveSessions == 0 && f.Router.AutomaticRecoveryAttempts == 0);
        });
        await Test("STRICT proxy rejection cannot fall back to reachable direct target", async () => {
            var proxy=new TcpListener(IPAddress.Loopback,0); var direct=new TcpListener(IPAddress.Loopback,0);
            proxy.Start();direct.Start();using var deadline=new CancellationTokenSource(3000);
            try {
                var serving=Task.Run(async()=>{using var c=await proxy.AcceptTcpClientAsync(deadline.Token);var data=new byte[1024];await c.GetStream().ReadAsync(data,deadline.Token);await c.GetStream().WriteAsync("HTTP/1.1 503 Unavailable\r\n\r\n"u8.ToArray(),deadline.Token);});
                var rejected=false;
                try {using var result=await ConnectTunnel.OpenAsync(new RouterConfig {ProxyHost="127.0.0.1",ProxyPort=((IPEndPoint)proxy.LocalEndpoint).Port},(IPEndPoint)direct.LocalEndpoint,_=>{},deadline.Token,policy:ProxyFailurePolicy.STRICT_PROXY);}
                catch(ConnectRejectedException){rejected=true;}
                await serving;Check(rejected && !direct.Pending());
            } finally {proxy.Stop();direct.Stop();}
        });
        await Test("dynamic Chrome and Edge selections remain STRICT and independent", () => {
            var config=new RouterConfig {Rules=[new(){Process="chrome.exe",Path=@"C:\Test\chrome.exe",Line=(GatewayLine)3,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY},new(){Process="msedge.exe",Path=@"C:\Test\msedge.exe",Line=(GatewayLine)4,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}]};
            var rules=new RuleEngine(config);var a=rules.Match("chrome.exe",@"C:\Test\chrome.exe");var b=rules.Match("msedge.exe",@"C:\Test\msedge.exe");
            Check(a.Line==(GatewayLine)3 && b.Line==(GatewayLine)4 && a.FailurePolicy==ProxyFailurePolicy.STRICT_PROXY && b.FailurePolicy==ProxyFailurePolicy.STRICT_PROXY);
            return Task.CompletedTask;
        });
        // Select only existing lifecycle fixtures: their Xray, owner job, driver
        // preparation and lease are fakes, unlike other acceptance entry points.
        DesktopIntegrationTests.Run((name,run) => {
            if (!name.StartsWith("desktop transactional lifecycle ",StringComparison.Ordinal)) return;
            total++;
            try {run();passed++;Console.WriteLine("PASS ACCEPT "+name);}
            catch(Exception error){Console.WriteLine("FAIL ACCEPT "+name+": "+error);}
        },Check);
        Console.WriteLine($"ACCEPT_RESULT {passed}/{total}; Capture=FAKE; Network=LOOPBACK_ONLY; ProductionTouched=NO");
        return passed==total?0:1;
    }
}

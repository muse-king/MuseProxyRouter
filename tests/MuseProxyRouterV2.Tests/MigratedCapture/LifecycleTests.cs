using System.Net;
using System.Net.Sockets;
using MuseProxyRouterV2.Core.Capture;

internal static class LifecycleTests
{
    private sealed class Clock : TimeProvider { public DateTimeOffset Now = DateTimeOffset.UtcNow; public override DateTimeOffset GetUtcNow() => Now; public void Advance(double seconds) => Now += TimeSpan.FromSeconds(seconds); }
    public static async Task<(int Passed, int Total)> RunAsync(bool longConnection = false)
    {
        int passed = 0, total = 0;
        void Check(bool ok) { if (!ok) throw new InvalidOperationException("Lifecycle assertion failed"); }
        async Task Test(string name, Func<Task> body) { total++; try { await body(); passed++; Console.WriteLine("PASS lifecycle " + name); } catch(Exception ex) { Console.WriteLine("FAIL lifecycle " + name + ": " + ex); } }
        Task Sync(Action body) { body(); return Task.CompletedTask; }
        var key = new FlowKey(IPAddress.Loopback, 41000, IPAddress.Parse("198.51.100.1"), 443);
        FlowRoute New(FlowTracker t, FlowKey k, uint isn = 1) => t.Observe(k, true, false, false, isn, () => new(k, RouteAction.PROXY, "test", "test.exe", 1, isn, false), out _);
        await Test("20000 sequential closed flows reclaim active and bound tombstones", () => Sync(() => {
            var t = new FlowTracker(); for(int i = 0; i < 20000; i++) { var k = key with { LocalPort = 10000 + i }; var r = New(t,k); Check(r.Action == RouteAction.PROXY); t.Closed(r); }
            Check(t.Statistics.ActiveFlows == 0 && t.Statistics.CapacityFailOpenCount == 0 && t.Statistics.TombstoneFlows <= 4096 && t.Statistics.PortMappings <= 4096);
        }));
        await Test("live capacity protection emits decision and counters", () => Sync(() => {
            var t = new FlowTracker(2); New(t,key); New(t,key with { LocalPort = 41001 });
            var k = key with { LocalPort = 41002 }; var r = t.Observe(k,true,false,false,1,()=>throw new Exception(),out var fresh);
            Check(fresh && r.Rule == "FAIL_OPEN_DIRECT_CAPACITY" && t.Statistics.CapacityFailOpenCount == 1 && t.Statistics.FailOpenCount == 1);
        }));
        await Test("closed tuple reuse new generation", () => Sync(() => { var t = new FlowTracker(); var old = New(t,key); t.Closed(old); var next = New(t,key,2); Check(next.Generation != old.Generation && next.Action == RouteAction.PROXY); }));
        await Test("delayed old cleanup cannot close new generation or port mapping", () => Sync(() => { var t = new FlowTracker(); var old = New(t,key); var next = New(t,key,2); t.Closed(old); Check(!t.IsActive(old) && t.IsActive(next) && t.Statistics.ActiveFlows == 1 && t.ByRelayPort(key.LocalPort)?.Generation == next.Generation); }));
        await Test("preexisting queued SYN protected then changed ISN redecided", () => Sync(() => { var t = new FlowTracker(); t.Preserve([key]); var first = New(t,key); Check(first.Preexisting); var next = New(t,key,2); Check(!next.Preexisting && next.Action == RouteAction.PROXY); }));
        await Test("preexisting absent from OS retires before tuple reuse", () => Sync(() => { var c = new Clock(); var t = new FlowTracker(clock:c); t.Preserve([key]); t.Collect(new HashSet<FlowKey>()); c.Advance(61); t.Collect(new HashSet<FlowKey>()); Check(New(t,key).Action == RouteAction.PROXY); }));
        await Test("established preexisting new SYN redecides immediately", () => Sync(() => { var t=new FlowTracker(); t.Preserve([key]); t.Observe(key,false,true,false,2,()=>throw new Exception(),out _); Check(New(t,key).Action==RouteAction.PROXY); }));
        await Test("half closed live flow retained beyond TTL", () => Sync(() => { var c = new Clock(); var t = new FlowTracker(clock:c); var r = New(t,key); t.Observe(key,false,true,false,2,()=>throw new Exception(),out _,true); c.Advance(86400); t.Collect(new HashSet<FlowKey>{key}); Check(t.Statistics.ActiveFlows == 1 && t.Statistics.ClosingFlows == 1 && t.ByRelayPort(key.LocalPort)?.Generation == r.Generation); }));
        await Test("long lived attached relay survives idle while OS connection exists", () => Sync(() => { var c = new Clock(); var t = new FlowTracker(clock:c); var r = New(t,key); Check(t.Attach(r)); t.Collect(new HashSet<FlowKey>{key}); c.Advance(86400); Check(t.Collect(new HashSet<FlowKey>{key}).Count==0 && t.Statistics.ActiveFlows == 1); }));
        await Test("attached relay OS absence requires repeated observations and grace", () => Sync(() => { var c=new Clock(); var t=new FlowTracker(clock:c); var r=New(t,key); t.Attach(r); Check(t.Collect(new HashSet<FlowKey>()).Count==0); c.Advance(59); Check(t.Collect(new HashSet<FlowKey>()).Count==0); c.Advance(2); var orphans=t.Collect(new HashSet<FlowKey>()); Check(orphans.Count==1 && orphans[0].Generation==r.Generation && t.Statistics.ActiveFlows==0); }));
        await Test("RST cleanup bounded tombstone expires", () => Sync(() => { var c = new Clock(); var t = new FlowTracker(clock:c); var r = New(t,key); t.Closed(r); Check(t.Statistics.ActiveFlows == 0 && t.ByRelayPort(key.LocalPort) != null); c.Advance(3); t.Collect(new HashSet<FlowKey>()); Check(t.Statistics.TombstoneFlows == 0 && t.Statistics.PortMappings == 0); }));
        await Test("orphan port reservation reclaimed after confirmed OS absence", () => Sync(() => { var c = new Clock(); var t = new FlowTracker(clock:c); New(t,key); t.Collect(new HashSet<FlowKey>()); c.Advance(61); t.Collect(new HashSet<FlowKey>()); c.Advance(3); t.Collect(new HashSet<FlowKey>()); Check(t.Statistics.ActiveFlows == 0 && t.Statistics.PortMappings == 0); }));
        await Test("port collision telemetry and old cleanup ownership", () => Sync(() => { var t = new FlowTracker(); var old = New(t,key); var conflict = New(t,key with { RemotePort = 80 }); Check(conflict.Action == RouteAction.DIRECT && t.Statistics.PortMappingConflicts == 1); t.Closed(conflict); Check(t.ByRelayPort(key.LocalPort)?.Generation == old.Generation); }));
        await Test("shutdown reset clears all lifecycle stores and permits next generation", () => Sync(() => { var t=new FlowTracker(); var old=New(t,key); t.Closed(old); New(t,key with { LocalPort=41001 }); t.Reset(); Check(t.Statistics.ActiveFlows==0 && t.Statistics.TombstoneFlows==0 && t.Statistics.PortMappings==0); Check(New(t,key).Generation > old.Generation); }));
        await Test("concurrent GC observe and generation cleanup", async () => { var t = new FlowTracker(); await Task.WhenAll(Enumerable.Range(0,8).Select(worker => Task.Run(() => { for(int i=0;i<3000;i++) { var k=key with { LocalPort = 42000+worker }; var old=New(t,k,(uint)(i*2+1)); var next=New(t,k,(uint)(i*2+2)); t.Closed(old); Check(t.ByRelayPort(k.LocalPort)?.Generation == next.Generation); t.Closed(next); if(i%100==0) t.Collect(new HashSet<FlowKey>()); } }))); Check(t.Statistics.ActiveFlows == 0 && t.Statistics.TombstoneFlows <= 4096); });
        await Test("worker completion and fault cannot report healthy", () => Sync(() => { var h = new DataplaneHealth(); h.Start(); var running = new TaskCompletionSource(); var stats = new FlowTracker().Statistics; Check(h.Evaluate(true,running.Task,running.Task,true,stats)==DataplaneState.HEALTHY); Check(h.Evaluate(true,Task.CompletedTask,running.Task,true,stats)==DataplaneState.FAULTED); h.Fault(new SocketException(10060)); Check(h.LastFatalError!.Contains("ErrorCode=10060") && h.Evaluate(true,running.Task,running.Task,true,stats)==DataplaneState.FAULTED); }));
        await Test("idle router stays healthy and upstream freshness ages", () => Sync(() => { var c=new Clock(); var h=new DataplaneHealth(c); h.Start(); var running=new TaskCompletionSource(); h.Upstream(true); Check(h.UpstreamStatus=="ONLINE_RECENT"); c.Advance(3600); Check(h.UpstreamStatus=="STALE" && h.Evaluate(true,running.Task,running.Task,true,new FlowTracker().Statistics)==DataplaneState.HEALTHY); h.Upstream(false); Check(h.UpstreamStatus=="UNREACHABLE"); }));
        await Test("received but unsent packet stalls degrade without idle false alarms", () => Sync(() => { var c=new Clock(); var h=new DataplaneHealth(c); h.Start(); var running=new TaskCompletionSource(); h.Packet(); c.Advance(31); Check(h.Evaluate(true,running.Task,running.Task,true,new FlowTracker().Statistics)==DataplaneState.DEGRADED); h.PacketSent(); Check(h.Evaluate(true,running.Task,running.Task,true,new FlowTracker().Statistics)==DataplaneState.HEALTHY); }));
        await Test("session network observation only validates without restart", () => Sync(() => { var h=new DataplaneHealth(); h.Start(); var running=new TaskCompletionSource(); foreach(var name in new[]{"SESSION_ConsoleConnect","SESSION_RemoteDisconnect","NETWORK_ADDRESS_CHANGE"}) { h.ObserveEvent(name); h.Validate(); Check(h.Evaluate(true,running.Task,running.Task,true,new FlowTracker().Statistics)==DataplaneState.HEALTHY); } Check(h.LastExternalEventName=="NETWORK_ADDRESS_CHANGE" && h.LastHealthCheck!=null); }));
        await Test("fallback then next new connection retries recovered proxy", async () => {
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var proxy=new TcpListener(IPAddress.Loopback,0); proxy.Start(); var endpoint=(IPEndPoint)proxy.LocalEndpoint; proxy.Stop();
            var target=new TcpListener(IPAddress.Loopback,0); target.Start();
            try {
                var accept=target.AcceptTcpClientAsync(deadline.Token).AsTask(); var failed=false;
                using(var first=await ConnectTunnel.OpenAsync(new(){ProxyHost="127.0.0.1",ProxyPort=endpoint.Port},(IPEndPoint)target.LocalEndpoint,s=>failed=s=="FAIL_OPEN_DIRECT",deadline.Token)) { using var peer=await accept; Check(failed); }
                proxy = new TcpListener(endpoint); proxy.Start(); var server=Task.Run(async()=>{ using var peer=await proxy.AcceptTcpClientAsync(deadline.Token); var request=new byte[4096]; await peer.GetStream().ReadAsync(request,deadline.Token); await peer.GetStream().WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),deadline.Token); });
                var connected=false; using var second=await ConnectTunnel.OpenAsync(new(){ProxyHost="127.0.0.1",ProxyPort=endpoint.Port},(IPEndPoint)target.LocalEndpoint,s=>connected=s=="CONNECTED",deadline.Token); await server; Check(connected);
            } finally { proxy.Stop(); target.Stop(); }
        });
        await Test("relay half close preserves reverse data and completes", async () => {
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var left=new TcpListener(IPAddress.Loopback,0); var right=new TcpListener(IPAddress.Loopback,0); left.Start(); right.Start();
            try {
                using var app=new TcpClient(); await app.ConnectAsync((IPEndPoint)left.LocalEndpoint,deadline.Token); using var inbound=await left.AcceptTcpClientAsync(deadline.Token);
                using var outbound=new TcpClient(); await outbound.ConnectAsync((IPEndPoint)right.LocalEndpoint,deadline.Token); using var remote=await right.AcceptTcpClientAsync(deadline.Token);
                var appStream=app.GetStream(); var remoteStream=remote.GetStream();
                var relay=ConnectTunnel.RelayAsync(inbound,outbound,deadline.Token); await appStream.WriteAsync(new byte[]{42},deadline.Token); app.Client.Shutdown(SocketShutdown.Send);
                var b=new byte[1]; await remoteStream.ReadExactlyAsync(b,deadline.Token); Check(b[0]==42); Check(await remoteStream.ReadAsync(b,deadline.Token)==0);
                await remoteStream.WriteAsync(new byte[]{99},deadline.Token); remote.Client.Shutdown(SocketShutdown.Send); await appStream.ReadExactlyAsync(b,deadline.Token); Check(b[0]==99); await relay.WaitAsync(deadline.Token);
            } finally { left.Stop(); right.Stop(); }
        });
        await Test("idle relay cancellation reliably completes", async () => {
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10)); using var cancel=new CancellationTokenSource();
            var left=new TcpListener(IPAddress.Loopback,0); var right=new TcpListener(IPAddress.Loopback,0); left.Start(); right.Start();
            try { using var app=new TcpClient(); await app.ConnectAsync((IPEndPoint)left.LocalEndpoint,deadline.Token); using var inbound=await left.AcceptTcpClientAsync(deadline.Token); using var outbound=new TcpClient(); await outbound.ConnectAsync((IPEndPoint)right.LocalEndpoint,deadline.Token); using var remote=await right.AcceptTcpClientAsync(deadline.Token); var relay=ConnectTunnel.RelayAsync(inbound,outbound,cancel.Token); cancel.Cancel(); try { await relay.WaitAsync(deadline.Token); } catch(Exception) when(relay.IsCompleted) {} Check(relay.IsCompleted); } finally { left.Stop(); right.Stop(); }
        });
        await Test("remote abortive close exits relay with socket diagnostics", async () => {
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var left=new TcpListener(IPAddress.Loopback,0); var right=new TcpListener(IPAddress.Loopback,0); left.Start(); right.Start();
            try {
                using var app=new TcpClient(); await app.ConnectAsync((IPEndPoint)left.LocalEndpoint,deadline.Token); using var inbound=await left.AcceptTcpClientAsync(deadline.Token);
                using var outbound=new TcpClient(); await outbound.ConnectAsync((IPEndPoint)right.LocalEndpoint,deadline.Token); using var remote=await right.AcceptTcpClientAsync(deadline.Token);
                var relay=ConnectTunnel.RelayAsync(inbound,outbound,deadline.Token);
                // Leave received data unread before aborting: a clean FIN must remain a legal half-close.
                await app.GetStream().WriteAsync(new byte[]{42},deadline.Token);
                while(remote.Available == 0) await Task.Delay(10,deadline.Token);
                remote.Client.LingerState=new LingerOption(true,0); remote.Dispose();
                try { await relay.WaitAsync(deadline.Token); } catch(Exception ex) when(relay.IsCompleted) { Check(DataplaneHealth.Describe(ex).Contains("Exception")); }
                Check(relay.IsCompleted && !deadline.IsCancellationRequested);
            } finally { left.Stop(); right.Stop(); }
        });
        if (longConnection) await Test("150 second real idle relay retains connection beyond keepalive time", async () => {
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(180)); using var cancel=new CancellationTokenSource();
            var left=new TcpListener(IPAddress.Loopback,0); var right=new TcpListener(IPAddress.Loopback,0); left.Start(); right.Start();
            try {
                using var app=new TcpClient(); await app.ConnectAsync((IPEndPoint)left.LocalEndpoint,deadline.Token); using var inbound=await left.AcceptTcpClientAsync(deadline.Token);
                using var outbound=new TcpClient(); await outbound.ConnectAsync((IPEndPoint)right.LocalEndpoint,deadline.Token); using var remote=await right.AcceptTcpClientAsync(deadline.Token);
                var relay=ConnectTunnel.RelayAsync(inbound,outbound,cancel.Token);
                using var process=System.Diagnostics.Process.GetCurrentProcess(); process.Refresh(); var before=process.PrivateMemorySize64; var handles=process.HandleCount; var threads=process.Threads.Count;
                for(int i=0;i<5;i++) { await Task.Delay(TimeSpan.FromSeconds(30),deadline.Token); Check(!relay.IsCompleted); Console.WriteLine($"LONG_RELAY_ALIVE seconds={(i+1)*30}"); }
                await app.GetStream().WriteAsync(new byte[]{42},deadline.Token); var b=new byte[1]; await remote.GetStream().ReadExactlyAsync(b,deadline.Token); Check(b[0]==42);
                await remote.GetStream().WriteAsync(new byte[]{99},deadline.Token); await app.GetStream().ReadExactlyAsync(b,deadline.Token); Check(b[0]==99);
                cancel.Cancel(); try { await relay.WaitAsync(deadline.Token); } catch(Exception) when(relay.IsCompleted) { }
                Check(relay.IsCompleted); process.Refresh();
                Console.WriteLine($"LONG_RELAY_METRICS before_bytes={before} after_bytes={process.PrivateMemorySize64} handles_before={handles} handles_after={process.HandleCount} threads_before={threads} threads_after={process.Threads.Count}");
            } finally { left.Stop(); right.Stop(); }
        });
        Console.WriteLine($"LIFECYCLE_RESULT {passed}/{total}"); return (passed,total);
    }
}



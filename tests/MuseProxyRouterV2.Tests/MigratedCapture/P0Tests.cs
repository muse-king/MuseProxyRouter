using System.Net.Sockets;
using System.Net;
using System.ComponentModel;
using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Reflection;
using MuseProxyRouterV2.Core.Capture;

internal static class P0Tests
{
    public static async Task<(int Passed, int Total)> ReproduceAsync()
    {
        int passed = 0, total = 0;
        async Task Test(string name, Func<Task> test) { total++; try { await test(); passed++; Console.WriteLine("PASS P0 " + name); } catch (Exception e) { Console.WriteLine("FAIL P0 " + name + ": " + e.GetType().Name); } }
        await Test("FAULTED status must not persist Error NONE", async () => {
            var root = Path.Combine(Path.GetTempPath(), "MuseP0Repro-" + Guid.NewGuid().ToString("N"));
            await using var d = new NetworkDiagnostics(new(root));
            d.RouterStatus("FAULTED", 12345, 0, "ONLINE_RECENT"); await d.FlushAsync();
            if (d.Snapshot().Recent.Last(e => e.Event == "ROUTER_STATUS").Error == "NONE") throw new InvalidOperationException();
        });
        await Test("UI log callback cannot escape Router worker", async () => {
            await using var router = new Router(new(), _ => throw new IOException("simulated observer failure"));
            typeof(Router).GetMethod("Emit", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(router, ["fixture.exe", 1, "", 0, "fixture", "DIRECT", "TEST", false]);
        });
        Console.WriteLine($"P0_REPRO_RESULT {passed}/{total}"); return (passed, total);
    }

    internal sealed class Capture : IPacketCapture
    {
        private readonly BlockingCollection<object> incoming = new();
        private int open = 1;
        public bool IsOpen => Volatile.Read(ref open) == 1;
        public bool HoldReceive;
        public readonly ManualResetEventSlim Held = new(false), Release = new(false);
        public Exception? SendError;
        public void Fail(Exception error) => incoming.Add(error);
        public void Packet() => incoming.Add(new byte[40]);
        public uint Receive(byte[] packet, byte[] address)
        {
            if (HoldReceive) { Held.Set(); Release.Wait(); throw new Win32Exception(995); }
            var next = incoming.Take(); if (next is Exception e) throw e;
            var data = (byte[])next; data.CopyTo(packet, 0); return (uint)data.Length;
        }
        public void Send(byte[] packet, uint length, byte[] address) { if (SendError is { } e) throw e; }
        public void Checksums(byte[] packet, uint length, byte[] address) { }
        public void Shutdown() { if (!HoldReceive) incoming.Add(new Win32Exception(995)); }
        public void Dispose() { if (Interlocked.Exchange(ref open, 0) == 1 && !HoldReceive) incoming.Add(new Win32Exception(6)); }
    }
    private sealed class Fixture : IAsyncDisposable
    {
        public readonly string Root = Path.Combine(Path.GetTempPath(), "MuseP0-" + Guid.NewGuid().ToString("N"));
        public readonly NetworkDiagnostics Diagnostics;
        public readonly Router Router;
        public readonly List<Capture> Captures = [];
        private readonly TcpClient unavailable = new(AddressFamily.InterNetwork);
        public Fixture(Func<TcpListener, CancellationToken, ValueTask<TcpClient>>? accept = null, bool failLogs = false,
            bool hold = false, string? disk = null, TimeSpan? shutdownTimeout = null, RouterConfig? config = null)
        {
            Diagnostics = new(new(disk ?? Root));
            var runtime = new RouterRuntime { RequiresAdministrator = false, Snapshot = () => [],
                OpenCapture = _ => { var c = new Capture { HoldReceive = hold }; Captures.Add(c); return c; },
                Accept = accept ?? ((l, t) => l.AcceptTcpClientAsync(t)), ShutdownTimeout = shutdownTimeout ?? TimeSpan.FromSeconds(3) };
            unavailable.Client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            config ??= new RouterConfig { ProxyHost = "127.0.0.1", ProxyPort = ((IPEndPoint)unavailable.Client.LocalEndPoint!).Port };
            Router = new(config, _ => { if (failLogs) throw new IOException("Authorization=SECRET Cookie=SECRET"); }, null, Diagnostics, runtime);
        }
        public async ValueTask DisposeAsync() { foreach (var c in Captures) c.Release.Set(); await Router.DisposeAsync(); await Diagnostics.DisposeAsync(); unavailable.Dispose(); }
    }
    private static void Check(bool ok) { if (!ok) throw new InvalidOperationException("Assertion failed"); }
    private static string ReadShared(string path) { using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); using var r = new StreamReader(s); return r.ReadToEnd(); }
    private static async Task Until(Func<bool> ok)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (!ok()) await Task.Delay(10, limit.Token);
    }
    public static async Task<(int Passed, int Total)> RunAsync()
    {
        int passed = 0, total = 0;
        async Task Test(string name, Func<Task> run) { total++; try { await run(); passed++; Console.WriteLine("PASS P0 " + name); } catch (Exception e) { Console.WriteLine("FAIL P0 " + name + ": " + e); } }
        await Test("capture exception records native code and worker phase", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Captures[0].Fail(new Win32Exception(1232, "SECRET"));
            await Until(() => f.Router.State == DataplaneState.FAULTED && f.Router.OpenCaptureHandles == 0);
            await f.Diagnostics.FlushAsync(); var fault = f.Diagnostics.Snapshot().LastCoreFault!;
            Check(fault.Worker == CoreWorker.Capture && fault.Stage == CoreStage.Receive && fault.Error == "WIN32_1232" && fault.RunId != "UNKNOWN" && fault.HResult != null);
            var logs = string.Join("", Directory.GetFiles(f.Root).Select(ReadShared)); Check(!logs.Contains("SECRET") && logs.Contains("CORE_WORKER_FAULT"));
        });
        await Test("listener failure unblocks and closes capture", async () => {
            var fail = new TaskCompletionSource<TcpClient>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var f = new Fixture((_, t) => new(fail.Task.WaitAsync(t))); await f.Router.StartAsync();
            fail.SetException(new SocketException(10053)); await Until(() => !f.Router.Running && f.Router.OpenCaptureHandles == 0);
            Check(f.Router.State == DataplaneState.FAULTED && f.Diagnostics.LastCoreFault!.Worker == CoreWorker.Listener);
        });
        await Test("unexpected closed handle never reports healthy", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Captures[0].Dispose();
            await Until(() => f.Diagnostics.LastCoreFault != null); Check(f.Router.State == DataplaneState.FAULTED && f.Diagnostics.LastCoreFault!.Error == "WIN32_6");
        });
        await Test("packet send failure records Send phase", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Captures[0].SendError = new Win32Exception(87); f.Captures[0].Packet();
            await Until(() => f.Diagnostics.LastCoreFault != null); Check(f.Diagnostics.LastCoreFault!.Stage == CoreStage.Send);
        });
        await Test("observer exception does not fault capture or listener", async () => {
            await using var f = new Fixture(failLogs: true); await f.Router.StartAsync();
            Check(f.Router.State == DataplaneState.HEALTHY && f.Diagnostics.LastCoreFault == null);
            Check(f.Diagnostics.Snapshot().Recent.Any(e => e.Event == "UI_LOG_CALLBACK_FAILED"));
            await f.Router.StopAsync(); Check(f.Router.State == DataplaneState.STOPPED);
        });
        await Test("faulted Start cannot overwrite generation or handle", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Captures[0].Fail(new IOException("fault"));
            await Until(() => f.Router.State == DataplaneState.FAULTED && f.Diagnostics.LastCoreFault != null); var run = f.Diagnostics.LastCoreFault!.RunId;
            try { await f.Router.StartAsync(); throw new Exception("Start unexpectedly succeeded"); } catch (InvalidOperationException) { }
            Check(f.Captures.Count == 1 && f.Router.State == DataplaneState.FAULTED && f.Diagnostics.LastCoreFault!.RunId == run);
        });
        await Test("manual cleanup then Start creates exactly one new generation", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Captures[0].Fail(new IOException("fault"));
            await Until(() => f.Router.State == DataplaneState.FAULTED); await f.Router.StopAsync(); await f.Router.StartAsync();
            Check(f.Captures.Count == 2 && !f.Captures[0].IsOpen && f.Captures[1].IsOpen && f.Router.State == DataplaneState.HEALTHY);
            Check(f.Diagnostics.LastCoreFault != null); // historical evidence survives recovery
        });
        await Test("active Owner Stop cannot trigger automatic recovery", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); await f.Router.StopAsync(); await Task.Delay(100);
            Check(f.Router.State == DataplaneState.STOPPED && f.Captures.Count == 1 && f.Router.AutomaticRecoveryAttempts == 0 && f.Diagnostics.LastCoreFault == null);
        });
        await Test("automatic restart budget is zero and fault remains visible", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Captures[0].Fail(new IOException());
            await Until(() => f.Router.State == DataplaneState.FAULTED); await Task.Delay(100);
            Check(f.Captures.Count == 1 && f.Router.AutomaticRecoveryAttempts == 0 && f.Router.RecoveryState == "MANUAL_RECOVERY_REQUIRED");
        });
        await Test("concurrent cancellation and Stop leaves no capture worker", async () => {
            for (int i = 0; i < 15; i++) { await using var f = new Fixture(); await f.Router.StartAsync();
                await Task.WhenAll(f.Router.StopAsync(), f.Router.StopAsync(), Task.Run(() => f.Captures[0].Fail(new Win32Exception(995))));
                Check(!f.Captures[0].IsOpen && f.Router.State == DataplaneState.STOPPED); }
        });
        await Test("concurrent starts do not duplicate capture handles", async () => {
            await using var f = new Fixture(); await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => f.Router.StartAsync()));
            Check(f.Captures.Count == 1); await f.Router.StopAsync();
        });
        await Test("shutdown timeout retains fault and prevents replacement", async () => {
            await using var f = new Fixture(hold: true, shutdownTimeout: TimeSpan.FromMilliseconds(60)); await f.Router.StartAsync(); f.Captures[0].Held.Wait();
            try { await f.Router.StopAsync(); throw new Exception("Stop unexpectedly succeeded"); } catch (OperationCanceledException) { }
            Check(f.Router.State == DataplaneState.FAULTED && f.Router.RecoveryState == "BLOCKED_SHUTDOWN");
            try { await f.Router.StartAsync(); throw new Exception("Start unexpectedly succeeded"); } catch (InvalidOperationException) { }
            Check(f.Captures.Count == 1 && f.Diagnostics.LastCoreFault!.Worker == CoreWorker.Shutdown); f.Captures[0].Release.Set();
        });
        await Test("failed manual startup retains accurate fault evidence", async () => {
            await using var d = new NetworkDiagnostics(new(Path.Combine(Path.GetTempPath(), "MuseP0Start-" + Guid.NewGuid().ToString("N"))));
            await using var r = new Router(new(), _ => { }, null, d, new RouterRuntime { RequiresAdministrator = false, Snapshot = () => [], OpenCapture = _ => throw new Win32Exception(5) });
            try { await r.StartAsync(); throw new Exception("Start unexpectedly succeeded"); } catch (Win32Exception) { }
            Check(r.State == DataplaneState.FAULTED && d.LastCoreFault!.Worker == CoreWorker.Startup && d.LastCoreFault.Error == "WIN32_5");
        });
        await Test("persistent Faulted state uses actual fault instead of NONE", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Captures[0].Fail(new Win32Exception(1232));
            await Until(() => f.Diagnostics.Snapshot().Recent.Any(e => e.Event == "ROUTER_STATUS" && e.Outcome == "FAULTED"));
            Check(f.Diagnostics.Snapshot().Recent.Last(e => e.Event == "ROUTER_STATUS").Error == "WIN32_1232");
        });
        await Test("core metadata retains pre-cancel and post-cancel context", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Captures[0].Fail(new IOException());
            await Until(() => f.Diagnostics.Snapshot().Recent.Any(e => e.Event == "CORE_FAULT_CANCELED"));
            var events = f.Diagnostics.Snapshot().Recent; var before = events.Last(e => e.Event == "CORE_WORKER_FAULT"); var after = events.Last(e => e.Event == "CORE_FAULT_CANCELED");
            Check(before.RunId == after.RunId && before.CaptureHandle == "OPEN" && before.ActiveFlows != null && before.ActiveRelays != null && after.CancellationReason == "CORE_FAULT_CANCELED");
        });
        await Test("blocked diagnostic disk cannot stop healthy Router", async () => {
            var path = Path.Combine(Path.GetTempPath(), "MuseP0Blocked-" + Guid.NewGuid().ToString("N")); await File.WriteAllTextAsync(path, "fixture");
            await using var f = new Fixture(disk: path); await f.Router.StartAsync(); await f.Diagnostics.FlushAsync();
            Check(f.Router.Running && f.Diagnostics.Snapshot().WriteFailures > 0);
            f.Captures[0].Fail(new Win32Exception(1232)); await Until(() => f.Router.State == DataplaneState.FAULTED); await f.Diagnostics.FlushAsync();
            Check(f.Diagnostics.LastCoreFault!.Error == "WIN32_1232");
        });
        await Test("saturated ordinary log queue preserves critical fault", async () => {
            var root = Path.Combine(Path.GetTempPath(), "MuseP0Queue-" + Guid.NewGuid().ToString("N")); await using var d = new NetworkDiagnostics(new(root, QueueCapacity: 1));
            for (int i = 0; i < 10000; i++) d.SystemEvent("OBSERVATION", "UNKNOWN");
            d.CoreFault(new(DateTimeOffset.UtcNow, "fixture-run", CoreWorker.Capture, CoreStage.Receive, typeof(Win32Exception).FullName!, "WIN32_1232", "OPEN", 123, 2, 1, "CORE_FAULT_CANCELED"));
            await d.FlushAsync(); Check(string.Join("", Directory.GetFiles(root).Select(ReadShared)).Contains("CORE_WORKER_FAULT"));
        });
        await Test("core fault journal respects rotation and metadata redaction", async () => {
            var root = Path.Combine(Path.GetTempPath(), "MuseP0Rotate-" + Guid.NewGuid().ToString("N")); await using var d = new NetworkDiagnostics(new(root, MaxFileBytes: 2048, MaxFiles: 3));
            for (int i = 0; i < 30; i++) { d.CoreFault(new(DateTimeOffset.UtcNow, "fixture", CoreWorker.Listener, CoreStage.Accept, typeof(IOException).FullName!, "IO_ERROR", "OPEN", 123, 0, 0, "CORE_FAULT_CANCELED")); await d.FlushAsync(); }
            Check(Directory.GetFiles(root).Length <= 3 && Directory.GetFiles(root).All(f => new FileInfo(f).Length <= 2048));
            Check(!d.ExportReport().Contains("SECRET"));
        });
        await Test("report and summary expose fault and safe recovery state", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); f.Diagnostics.Forwarded(); f.Captures[0].Fail(new IOException("Cookie=SECRET"));
            await Until(() => f.Router.State == DataplaneState.FAULTED); using var json = JsonDocument.Parse(f.Diagnostics.ExportReport());
            Check(json.RootElement.GetProperty("AutomaticRecoveryAttempts").GetInt32() == 0 && json.RootElement.GetProperty("LastCoreFault").GetProperty("Error").GetString() == "IO_ERROR");
            Check(f.Diagnostics.Summary().Contains("LastForward=") && !f.Diagnostics.Summary().Contains("SECRET"));
        });
        await Test("critical journal survives ordinary connection log churn", async () => {
            var root = Path.Combine(Path.GetTempPath(), "MuseP0Retention-" + Guid.NewGuid().ToString("N")); await using var d = new NetworkDiagnostics(new(root, MaxFileBytes: 2048, MaxFiles: 2));
            d.CoreFault(new(DateTimeOffset.UtcNow, "retained-run", CoreWorker.Capture, CoreStage.Receive, typeof(IOException).FullName!, "IO_ERROR", "OPEN", 123, 0, 0, "CORE_FAULT_CANCELED")); await d.FlushAsync();
            for (int i = 0; i < 80; i++) { d.SystemEvent("CONNECTION_OBSERVATION", "UNKNOWN"); await d.FlushAsync(); }
            var files = Directory.GetFiles(Path.Combine(root, "CoreFaults")); Check(files.Length <= 2 && files.All(p => new FileInfo(p).Length <= 2048) && string.Join("", files.Select(ReadShared)).Contains("retained-run"));
        });
        await Test("connection mapper concurrent collection preserves other relays", () => {
            var tracker = new FlowTracker(enforceStrictCapacity: true); var keys = Enumerable.Range(0, 128).Select(i => new FlowKey(IPAddress.Loopback, 40000 + i, IPAddress.Loopback, 30000 + i)).ToArray();
            Parallel.ForEach(keys, key => { var r = tracker.Observe(key, true, false, false, 1, () => new(key, RouteAction.PROXY, "fixture", "fixture.exe", 1, 1, false), out _); tracker.Attach(r); tracker.Collect(keys.ToHashSet()); Check(tracker.IsActive(r)); tracker.Closed(r); });
            tracker.Reset(); Check(tracker.Statistics.PortMappings == 0 && tracker.Statistics.ActiveFlows == 0); return Task.CompletedTask;
        });
        await Test("malformed accepted connection is observed without global fault", async () => {
            await using var f = new Fixture(); await f.Router.StartAsync(); using var socket = new TcpClient(); socket.Dispose();
            var task = (Task)typeof(Router).GetMethod("HandleObservedAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(f.Router, [socket, CancellationToken.None])!; await task;
            Check(f.Router.Running && f.Diagnostics.LastCoreFault == null);
        });
        await Test("restart reloads bounded fault history without changing health", async () => {
            var root = Path.Combine(Path.GetTempPath(), "MuseP0History-" + Guid.NewGuid().ToString("N"));
            await using (var d = new NetworkDiagnostics(new(root))) { d.CoreFault(new(DateTimeOffset.UtcNow, "old-run", CoreWorker.Capture, CoreStage.Send, typeof(IOException).FullName!, "IO_ERROR", "OPEN", 123, 2, 1, "CORE_FAULT_CANCELED")); await d.FlushAsync(); }
            await using var restarted = new NetworkDiagnostics(new(root));
            Check(restarted.LastCoreFault?.RunId == "old-run" && restarted.Snapshot().RouterState == "STOPPED" && restarted.Snapshot().AutomaticRecoveryAttempts == 0);
        });
        await Test("old fault is never attributed to a new failed generation", async () => {
            var root = Path.Combine(Path.GetTempPath(), "MuseP0OldFault-" + Guid.NewGuid().ToString("N")); await using var d = new NetworkDiagnostics(new(root));
            d.CoreFault(new(DateTimeOffset.UtcNow, "old-run", CoreWorker.Capture, CoreStage.Send, typeof(IOException).FullName!, "IO_ERROR", "OPEN", 123, 2, 1, "CORE_FAULT_CANCELED"));
            d.RuntimeState("new-run", "STARTING", "MANUAL_START"); d.RouterStatus("FAULTED", 123, 0, "UNKNOWN");
            Check(d.Snapshot().Recent.Last(e => e.Event == "ROUTER_STATUS").Error == "CORE_FAULT_DETAILS_UNAVAILABLE");
        });
        await Test("single RST does not interrupt another real Router relay", SingleConnectionAsync);
        await Test("local VM-proxy outage then recovery does not fault Router", UpstreamRecoveryAsync);
        Console.WriteLine($"P0_RESULT {passed}/{total}"); return (passed, total);
    }

    private sealed class Echo : IAsyncDisposable
    {
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource cancel = new();
        private readonly ConcurrentBag<Task> sessions = new();
        private readonly Task loop;
        public IPEndPoint Endpoint => (IPEndPoint)listener.LocalEndpoint;
        public Echo() { listener.Start(); loop = Task.Run(async () => { try { while (true) { var peer = await listener.AcceptTcpClientAsync(cancel.Token); sessions.Add(Task.Run(async () => { using (peer) { try { var b = new byte[1024]; int n; while ((n = await peer.GetStream().ReadAsync(b, cancel.Token)) > 0) await peer.GetStream().WriteAsync(b.AsMemory(0, n), cancel.Token); } catch (Exception e) when (e is IOException or SocketException or OperationCanceledException) { } } })); } } catch (OperationCanceledException) { } }); }
        public async ValueTask DisposeAsync() { await cancel.CancelAsync(); listener.Stop(); await loop; await Task.WhenAll(sessions); cancel.Dispose(); }
    }
    private static async Task<TcpClient> ConnectRoute(Router router, IPEndPoint target)
    {
        var client = new TcpClient(AddressFamily.InterNetwork); client.Client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var source = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        var tracker = (FlowTracker)typeof(Router).GetField("tracker", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(router)!;
        var key = new FlowKey(IPAddress.Loopback, source, IPAddress.Loopback, target.Port);
        tracker.Observe(key, true, false, false, 1, () => new(key, RouteAction.PROXY, "fixture", "fixture.exe", 123, 1, false), out _);
        await client.ConnectAsync(IPAddress.Loopback, router.ListenerPort); return client;
    }
    private static async Task Ping(TcpClient client)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await client.GetStream().WriteAsync("ping"u8.ToArray(), timeout.Token); var b = new byte[4]; await client.GetStream().ReadExactlyAsync(b, timeout.Token); Check(Encoding.ASCII.GetString(b) == "ping");
    }
    private static async Task SingleConnectionAsync()
    {
        await using var echo = new Echo(); await using var f = new Fixture(); await f.Router.StartAsync();
        using var good = await ConnectRoute(f.Router, echo.Endpoint); using var bad = await ConnectRoute(f.Router, echo.Endpoint);
        await Ping(good); await Ping(bad); bad.Client.LingerState = new LingerOption(true, 0); bad.Dispose();
        await Task.Delay(40); await Ping(good); Check(f.Router.Running && f.Router.State != DataplaneState.FAULTED && f.Diagnostics.LastCoreFault == null && f.Diagnostics.Snapshot().LastSuccessfulForward != null);
    }
    private static async Task UpstreamRecoveryAsync()
    {
        await using var echo = new Echo(); var proxy = new TcpListener(IPAddress.Loopback, 0); proxy.Start();
        var config = new RouterConfig { ProxyHost = "127.0.0.1", ProxyPort = ((IPEndPoint)proxy.LocalEndpoint).Port };
        await using var f = new Fixture(config: config); await f.Router.StartAsync();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var serving = Task.Run(async () => {
            for (int i = 0; i < 2; i++) {
                using var peer = await proxy.AcceptTcpClientAsync(deadline.Token); var stream = peer.GetStream(); var b = new byte[1]; var header = new List<byte>();
                do { await stream.ReadExactlyAsync(b, deadline.Token); header.Add(b[0]); } while (header.Count < 4 || !header.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray()));
                if (i == 0) { await stream.WriteAsync("HTTP/1.1 503 Unavailable\r\n\r\n"u8.ToArray(), deadline.Token); continue; }
                await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), deadline.Token);
                await stream.ReadExactlyAsync(new byte[4], deadline.Token); await stream.WriteAsync("ping"u8.ToArray(), deadline.Token);
            }
        });
        try {
            using (var fallback = await ConnectRoute(f.Router, echo.Endpoint)) await Ping(fallback);
            Check(f.Diagnostics.Snapshot().Recent.Any(e => e.Event == "HTTPS_CONNECT_FAILED" && e.Error == "CONNECT_HTTP_503") && f.Router.Running && f.Diagnostics.LastCoreFault == null);
            using var resumed = await ConnectRoute(f.Router, echo.Endpoint); await Ping(resumed); await serving;
            Check(f.Diagnostics.Snapshot().Recent.Any(e => e.Event == "TUNNEL_ESTABLISHED") && f.Router.State == DataplaneState.HEALTHY && f.Diagnostics.LastCoreFault == null);
        }
        finally { proxy.Stop(); }
    }
}



using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace MuseProxyRouterV2.Core.Capture;

public sealed class Router : IAsyncDisposable
{
    private readonly RouterConfig config;
    private readonly RuleSnapshot rules;
    private readonly Action<ConnectionLog> log;
    private readonly NetworkDiagnostics? networkDiagnostics;
    private readonly FlowTracker tracker = new(enforceStrictCapacity: true);
    private readonly ConcurrentDictionary<long, Task> sessions = new();
    private readonly ConcurrentDictionary<long, (FlowRoute Route, CancellationTokenSource Stop)> relayCancellation = new();
    private readonly SemaphoreSlim lifecycle = new(1);
    private readonly int[]? testPorts;
    private readonly ExactTestScope? testScope;
    private readonly MuseProxyRouterV2.Core.OwnedProcessClaim? testOwner;
    private readonly RouterRuntime runtime;
    private readonly bool shared;
    private readonly object faultGate = new();
    private string runId = "UNKNOWN";
    private int faultSignaled, manualStopRequested;
    public string RecoveryState { get; private set; } = "STOPPED";
    public int AutomaticRecoveryAttempts => 0; // Automatic restart is deliberately disabled.
    private CancellationTokenSource? stop;
    private TcpListener? listener;
    private IPacketCapture? handle;
    private Task? packetTask, acceptTask, maintenanceTask;
    private readonly object captureSendGate=new();private UdpDataplane? udp;
    public int ActiveUdpSessions=>udp?.Count??0;
    public DataplaneHealth Health { get; } = new();
    public FlowStatistics Flows => tracker.Statistics;
    public DataplaneState State => Health.Evaluate(OpenCaptureHandles != 0, packetTask, acceptTask, ListenerPort != 0, Flows);
    public string Diagnostics
    {
        get {
            var f = Flows;
            return $"State={State}; ActiveFlows={f.ActiveFlows}; Closing={f.ClosingFlows}; Tombstones={f.TombstoneFlows}; Capacity={f.FlowCapacity}; Utilization={(double)f.ActiveFlows / f.FlowCapacity:P1}; CapacityFailOpen={f.CapacityFailOpenCount}; PortMappings={f.PortMappings}; Conflicts={f.PortMappingConflicts}; Relays={ActiveSessions}; UDP={ActiveUdpSessions}; Direct={f.DirectCount}; Proxy={f.ProxyCount}; FailOpen={f.FailOpenCount + Health.UpstreamFailOpenCount}; GCRemoved={f.FlowGCRemovedCount}; PacketWorker={packetTask?.Status}; AcceptWorker={acceptTask?.Status}; Handle={OpenCaptureHandles}; Listener={ListenerPort}; {Health.Diagnostics}";
        }
    }
    private long id;
    private bool shutdownIncomplete;
    private IReadOnlyList<VerifiedProcessIdentity> controlProcesses=[];
    public bool Running => handle is { IsOpen: true } && stop is { IsCancellationRequested: false };
    public int ActiveSessions => sessions.Values.Count(t => !t.IsCompleted);
    public int ListenerPort { get { try { return listener?.LocalEndpoint is IPEndPoint endpoint ? endpoint.Port : 0; } catch (InvalidOperationException) { return 0; } } }
    public int OpenCaptureHandles => handle is { IsOpen: true } ? 1 : 0;
    public string CaptureHandleToken=>handle?.Identity??"NONE";
    public bool? LastCaptureCloseAcknowledged { get; private set; }
    public static bool IsAdministrator
    {
        get { if(!OperatingSystem.IsWindows())return false;using var identity = WindowsIdentity.GetCurrent(); return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator); }
    }
    // Test scope is internal to the test harness: limits kernel capture to owned
    // source ports, so validating this engine cannot capture ChatGPT's sockets.
    public Router(RouterConfig config, Action<ConnectionLog> log, int[]? testPorts = null, NetworkDiagnostics? diagnostics = null,ExactTestScope? testScope=null,MuseProxyRouterV2.Core.OwnedProcessClaim? testOwner=null)
        : this(config, log, testPorts, diagnostics, new RouterRuntime(),testScope,testOwner) { }
    internal Router(RouterConfig config, Action<ConnectionLog> log, int[]? testPorts, NetworkDiagnostics? diagnostics, RouterRuntime runtime,ExactTestScope? testScope=null,MuseProxyRouterV2.Core.OwnedProcessClaim? testOwner=null,bool shared=false)
    {
        this.runtime = runtime;
        this.shared=shared;if(shared)SharedCapture.Validate(config);
        this.testScope=testScope;this.testOwner=testOwner;testScope?.Validate();
        config.Validate(); this.config = config; rules = new(config); this.log = log; networkDiagnostics = diagnostics;
        this.testPorts = testPorts is null ? null : testPorts.Where(p => p is > 0 and <= 65535).Distinct().ToArray();
        if (testPorts is not null && this.testPorts!.Length == 0) throw new ArgumentException("Empty test scope");
    }
    // New flows only. Does not touch handles, workers, mappings, sockets or relays.
    public void UpdateRules(IEnumerable<ProcessRule> updated) {
        var next = updated.ToArray();
        rules.Replace(next);
    }
    public async Task StartAsync(CancellationToken token = default)
    {
        await lifecycle.WaitAsync(token);
        try
        {
            lock(faultGate)
            {
                if(stop is not null&&(faultSignaled!=0||Health.LastFatalError is not null))throw new InvalidOperationException("FAULTED 代际尚未清理，禁止报告启动成功。");
                if(Running)return;
            }
            if (shutdownIncomplete) throw new InvalidOperationException("Previous worker shutdown was incomplete; do not reuse this Router instance.");
            // Never replace a faulted generation until every old worker has joined.
            if (stop is not null) throw new InvalidOperationException("Faulted instance requires a complete Stop before manual Start.");
            if(runtime.RequiresAdministrator&&!shared&&(testScope is null||testOwner is null))throw new UnauthorizedAccessException("真实测试禁止全局捕获；必须提供严格五元组及测试进程身份。");
            if(runtime.RequiresAdministrator&&!shared)MuseProxyRouterV2.Core.CaptureProcessIdentity.RequireAlive(testOwner!);
            if (runtime.RequiresAdministrator) CaptureAuthorization.Demand();
            if (runtime.RequiresAdministrator && !IsAdministrator) throw new UnauthorizedAccessException("Administrator privilege required; Routing remains OFF.");
            runId = Guid.NewGuid().ToString("N"); faultSignaled = 0; manualStopRequested = 0;
            SetRecovery("STARTING", "MANUAL_START");
            stop = new CancellationTokenSource();
            try {
            Health.Start();
            controlProcesses=config.ControlProcesses.ToArray();
            if(runtime.RequiresAdministrator)controlProcesses=controlProcesses.Append(Native.ReadProcessIdentity(Environment.ProcessId)).ToArray();
            tracker.Preserve(runtime.Snapshot(),key=>SelectRoute(key,0));
            listener = new TcpListener(shared?IPAddress.Any:runtime.RequiresAdministrator&&testScope is not null?testScope.Key.Local:IPAddress.Loopback, 0);
            listener.Start(128);
            var relayPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            var sources = testPorts is null ? "true" : "(" + string.Join(" or ", testPorts.Select(p => $"tcp.SrcPort == {p}")) + ")";
            var filter = shared?SharedCapture.Filter:testScope?.Generate(relayPort)??$"ip and tcp and not impostor and (outbound or loopback) and (({sources}) or tcp.SrcPort == {relayPort})";
            if(runtime.RequiresAdministrator)CaptureFilterValidation.Compile(filter);
            handle = runtime.OpenCapture(filter);
            // Close the snapshot/capture race. A SYN already in the queue for a
            // socket existing at this point is deliberately bypassed.
            tracker.Preserve(runtime.Snapshot(),key=>SelectRoute(key,0));
            var runToken = stop.Token;
            if(shared)udp=new(config.UdpGateways,key=>SelectUdpRoute(key),InjectUdp,
                (name,error)=>networkDiagnostics?.SystemEvent(name,"UDP4_STRICT",error,runId,CoreWorker.Connection,CoreStage.Handle),runToken,runtime.UdpIdleTimeout);
            packetTask = Task.Factory.StartNew(() => PacketLoop(relayPort, runToken), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            acceptTask = AcceptAsync(listener, runToken);
            maintenanceTask = MaintainAsync(runToken);
            lock (faultGate) if (faultSignaled == 0) SetRecovery("RUNNING", "MANUAL_START_COMPLETED");
            Emit("router", Environment.ProcessId, "", 0, "Start", "BYPASS existing / route new", "ROUTING_ON", false);
            networkDiagnostics?.RouterStatus(State.ToString(), ListenerPort, ActiveSessions, Health.UpstreamStatus);
            } catch (Exception ex) {
                SignalCoreFault(CoreWorker.Startup, CoreStage.Start, ex, stop.Token);
                // References remain owned until Stop joins any partially started workers.
                throw;
            }
        }
        finally { lifecycle.Release(); }
    }
    private void PacketLoop(int relayPort, CancellationToken token)
    {
        var packet = new byte[65535]; var address = new byte[80];
        var stage = CoreStage.Receive;
        try
        {
            while (!token.IsCancellationRequested)
            {
                stage = CoreStage.Receive;
                var length = handle!.Receive(packet, address);
                stage = CoreStage.Parse;
                if(shared && UdpPacket.IsUdp(packet,checked((int)length))) {
                    Health.Packet();var datagram=UdpPacket.Parse(packet,checked((int)length),address);
                    if(datagram is null)networkDiagnostics?.SystemEvent("UDP_REJECTED","MALFORMED_FRAGMENTED_OR_OVERSIZED",runId:runId);
                    else {
                        var route=SelectUdpRoute(datagram.Key);
                        networkDiagnostics?.SystemEvent("UDP_DECISION",$"{route.Rule};Line={(int)route.Line}",runId:runId);
                        if(route.Blocked||route.Action==RouteAction.DIRECT)udp!.Revoke(datagram.Key);
                        if(!route.Blocked && route.Action==RouteAction.DIRECT){lock(captureSendGate)handle.Send(packet,length,address);}
                        else if(!route.Blocked)udp!.Submit(datagram,route);
                    }
                    Health.PacketSent();continue;
                }
                var tcp = TcpPacket.Parse(packet, checked((int)length));
                Health.Packet();
                if(tcp is null && shared) {networkDiagnostics?.SystemEvent("UNKNOWN_REJECTED","CAPTURED_PACKET_UNPARSEABLE",runId:runId);Health.PacketSent();continue;}
                var modified = false;
                if (tcp is not null)
                {
                    if (tcp.Key.LocalPort == relayPort)
                    {
                        var route = tracker.ByRelayEndpoint(tcp.Key.RemotePort, tcp.Key.Local, tcp.Key.Remote);
                        if (route is not null) { if(tcp.Syn)networkDiagnostics?.Find(route.ConnectionId)?.Event("RELAY_SYN_RESPONSE","RESTORE");stage = CoreStage.Rewrite; tcp.Restore(route, address); modified = true; }
                        else {networkDiagnostics?.SystemEvent("UNKNOWN_REJECTED","RELAY_MAPPING_UNVERIFIED",runId:runId);Health.PacketSent();continue;}
                    }
                    else
                    {
                        FlowRoute Decide()
                        {
                            var selected=SelectRoute(tcp.Key,tcp.Sequence);
                            if(testScope is not null && testOwner is not null && !selected.Blocked) {
                                CaptureProcessIdentity.RequireAlive(testOwner);
                                if(selected.Pid!=testOwner.Pid||!string.Equals(selected.OwnerPath,testOwner.ExePath,StringComparison.OrdinalIgnoreCase))throw new UnauthorizedAccessException("测试五元组归属发生变化，停止捕获。");
                            }
                            return selected;
                        }
                        stage = CoreStage.Route;
                        var route = tracker.Observe(tcp.Key, tcp.Syn, tcp.Ack, tcp.Rst, tcp.Sequence, Decide, out var first, tcp.Fin);
                        if (first) Emit(route.Process, route.Pid, route.Key.Remote.ToString(), route.Key.RemotePort, route.Rule, route.Action.ToString(), route.Rule.StartsWith("FAIL_OPEN") ? route.Rule : "NEW_CONNECTION", route.Rule.StartsWith("FAIL_OPEN"));
                        if (first) networkDiagnostics?.Begin(route);
                        if (route.Blocked) { if (first) networkDiagnostics?.Find(route.ConnectionId)?.Close(route.Rule=="UNKNOWN_REJECTED"?"UNKNOWN_REJECTED":"STRICT_PROXY_REJECTED"); Health.PacketSent(); continue; }
                        if (tcp.Fin) networkDiagnostics?.Find(route.ConnectionId)?.Event("PACKET_FIN", "HALF_CLOSE_OBSERVED");
                        if (tcp.Rst) {
                            var diagnostic = networkDiagnostics?.Find(route.ConnectionId);
                            diagnostic?.Event("PACKET_RST", "RESET_OBSERVED");
                            if (route.Action == RouteAction.DIRECT) diagnostic?.Close("RESET_OBSERVED");
                        }
                        if (route.Action == RouteAction.PROXY) { if(tcp.Syn)networkDiagnostics?.Find(route.ConnectionId)?.Event("TARGET_SYN","REDIRECT");stage = CoreStage.Rewrite; tcp.Redirect(relayPort, address); modified = true; }
                        // FIN is a half-close; preserve translation through the last
                        // ACK. Never tear down mappings on just the first FIN.
                        if (tcp.Rst) tracker.Closed(route);
                    }
                }
                stage = CoreStage.Checksums;
                lock(captureSendGate){if (modified) handle!.Checksums(packet, length, address);
                stage = CoreStage.Send; handle!.Send(packet, length, address);}
                Health.PacketSent();
            }
        }
        catch (Exception ex)
        {
            SignalCoreFault(CoreWorker.Capture, stage, ex, token);
        }
        finally { lock(captureSendGate)SafeCleanup(() => handle?.Dispose(), CoreStage.Cleanup); }
    }
    private FlowRoute SelectUdpRoute(FlowKey key)=>ProcessRouting.Resolve(key,0,runtime.IdentifyUdp,rules.Match,controlProcesses,
        (error,attempt)=>networkDiagnostics?.SystemEvent("UDP_IDENTITY_RETRY",$"Attempt={attempt};Max=3",error,runId,CoreWorker.Capture,CoreStage.Route));
    private void InjectUdp(byte[] packet,byte[] address)
    {
        try{lock(captureSendGate){if(!Running)return;handle!.Checksums(packet,(uint)packet.Length,address);handle.Send(packet,(uint)packet.Length,address);}Health.Forward();networkDiagnostics?.Forwarded();}
        catch(Exception error){SignalCoreFault(CoreWorker.Capture,CoreStage.Send,error,stop?.Token??CancellationToken.None);throw;}
    }
    private FlowRoute SelectRoute(FlowKey key,uint sequence)
    {
        var route=ProcessRouting.Resolve(key,sequence,runtime.Identify,rules.Match,controlProcesses,
            (error,attempt)=>networkDiagnostics?.SystemEvent("IDENTITY_RETRY",$"Attempt={attempt};Max=3",error,runId,CoreWorker.Capture,CoreStage.Route));
        networkDiagnostics?.SystemEvent("IDENTITY_DECISION",route.Rule,runId:runId,worker:CoreWorker.Capture,stage:CoreStage.Route);
        return route;
    }
    private async Task AcceptAsync(TcpListener local, CancellationToken token)
    {
        var consecutiveResets = 0;
        try
        {
            while (!token.IsCancellationRequested)
            {
                TcpClient socket;
                try { socket = await runtime.Accept(local, token); }
                catch (SocketException error) when (!token.IsCancellationRequested && error.SocketErrorCode == SocketError.ConnectionReset)
                {
                    // A reset of one pending connection does not establish that the
                    // listening socket failed. Never recreate the listener/capture here.
                    consecutiveResets++;
                    var listening = AcceptListenerValid(local, token);
                    if (!listening || consecutiveResets >= 5) {
                        AcceptObservation("ACCEPT_RETRY_REFUSED", error, listening, consecutiveResets, 0);
                        throw;
                    }
                    var delayMs = 50 << (consecutiveResets - 1); // 50/100/200/400ms, then fault.
                    AcceptObservation("ACCEPT_RETRY", error, true, consecutiveResets, delayMs);
                    await Task.Delay(delayMs, token).ConfigureAwait(false);
                    if (!AcceptListenerValid(local, token)) {
                        token.ThrowIfCancellationRequested();
                        AcceptObservation("ACCEPT_RETRY_REFUSED", error, false, consecutiveResets, 0);
                        throw;
                    }
                    continue;
                }
                if (consecutiveResets != 0) {
                    AcceptObservation("ACCEPT_RECOVERED", null, true, consecutiveResets, 0);
                    consecutiveResets = 0;
                }
                var next = Interlocked.Increment(ref id);
                sessions[next] = HandleObservedAsync(socket, token);
                // Completed handlers have already observed their own exceptions.
                foreach (var pair in sessions.Where(p => p.Value.IsCompleted)) sessions.TryRemove(pair.Key, out _);
            }
        }
        catch (Exception ex) when (token.IsCancellationRequested && ex is OperationCanceledException or SocketException or ObjectDisposedException) { }
        catch (Exception ex) { SignalCoreFault(CoreWorker.Listener, CoreStage.Accept, ex, token); }
    }
    private bool AcceptListenerValid(TcpListener local, CancellationToken token)
    {
        if (token.IsCancellationRequested || Volatile.Read(ref manualStopRequested) != 0 ||
            Volatile.Read(ref faultSignaled) != 0 || !Running || !ReferenceEquals(listener, local)) return false;
        try {
            var socket = local.Server;
            return !socket.SafeHandle.IsClosed && !socket.SafeHandle.IsInvalid && socket.IsBound &&
                local.LocalEndpoint is IPEndPoint { Port: > 0 } &&
                Convert.ToInt32(socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.AcceptConnection)) == 1;
        } catch (Exception error) when (error is SocketException or ObjectDisposedException or InvalidOperationException) { return false; }
    }
    private void AcceptObservation(string name, Exception? error, bool listening, int consecutive, int delayMs) =>
        networkDiagnostics?.SystemEvent(name, $"Listening={listening};Port={ListenerPort};Consecutive={consecutive};BackoffMs={delayMs}",
            error, runId, CoreWorker.Listener, CoreStage.Accept);
    private async Task HandleObservedAsync(TcpClient socket, CancellationToken token)
    {
        try { await HandleAsync(socket, token); }
        catch (Exception ex) {
            networkDiagnostics?.SystemEvent(token.IsCancellationRequested ? "CONNECTION_WORKER_CANCELED" : "CONNECTION_WORKER_FAILED", "CONNECTION_ONLY", ex, runId, CoreWorker.Connection, CoreStage.Handle);
        } finally { socket.Dispose(); }
    }
    private async Task HandleAsync(TcpClient inbound, CancellationToken token)
    {
        using (inbound)
        {
            FlowRoute? route;
            try {
                var peer = (IPEndPoint)inbound.Client.RemoteEndPoint!;
                var local = (IPEndPoint)inbound.Client.LocalEndPoint!;
                var peerAddress = peer.Address;
                route = tracker.ByRelayEndpoint(peer.Port, local.Address, peerAddress);
                if (route is null || !peerAddress.Equals(route.Key.Remote) || !tracker.Attach(route)) {
                    Emit("router", Environment.ProcessId, "", 0, "Relay mapping", "REJECT", "RELAY_MAPPING_MISSING_OR_RETIRED", false); return;
                }
            } catch (Exception ex) {
                Emit("router", Environment.ProcessId, "", 0, "Relay accept", "REJECT", DataplaneHealth.Describe(ex), false); return;
            }
            var selected = route.Decision;
            var diagnostic = networkDiagnostics?.Find(route.ConnectionId) ?? networkDiagnostics?.Begin(route);
            string closedReason = "EOF"; Exception? closedError = null;
            var actualAction = "PROXY";
            using var relayStop = CancellationTokenSource.CreateLinkedTokenSource(token);
            relayCancellation[route.Generation] = (route, relayStop); token = relayStop.Token;
            try
            {
                var target = new IPEndPoint(route.Key.Remote, route.Key.RemotePort);
                if(selected.Rule == "STRICT_PROXY_OWNER_PATH_UNKNOWN") throw new IOException("OWNER_PATH_UNVERIFIED");
                var upstream = DualLineRouting.Endpoint(config, selected.Line);
                using var outbound = selected.Action == RouteAction.PROXY
                    ? await ConnectTunnel.OpenAsync(config, target, status =>
                    {
                        actualAction = status == "FAIL_OPEN_DIRECT" ? "DIRECT" : status == "STRICT_PROXY_REJECTED" ? "REJECT" : $"PROXY {upstream.Host}:{upstream.Port}";
                        Health.Upstream(status == "CONNECTED", status == "FAIL_OPEN_DIRECT");
                        Emit(route.Process, route.Pid, route.Key.Remote.ToString(), route.Key.RemotePort, selected.Rule, actualAction, status, status == "FAIL_OPEN_DIRECT");
                    }, token, ex => Emit(route.Process, route.Pid, route.Key.Remote.ToString(), route.Key.RemotePort, selected.Rule, selected.FailurePolicy == ProxyFailurePolicy.STRICT_PROXY ? "REJECT" : "DIRECT", DataplaneHealth.Describe(ex), selected.FailurePolicy != ProxyFailurePolicy.STRICT_PROXY), diagnostic, selected.FailurePolicy, selected.Line)
                    : await ConnectTunnel.OpenDirectAsync(target, token);
                if (selected.Action == RouteAction.DIRECT)
                {
                    actualAction = "DIRECT";
                    Emit(route.Process, route.Pid, route.Key.Remote.ToString(), route.Key.RemotePort, selected.Rule, actualAction, "DIRECT_CONNECTED", false);
                }
                await ConnectTunnel.RelayAsync(inbound, outbound, token, () => { Health.Forward(); networkDiagnostics?.Forwarded(); }, diagnostic);
            }
            catch (Exception ex)
            { closedReason = token.IsCancellationRequested ? (manualStopRequested != 0 ? "OWNER_STOP" : faultSignaled != 0 ? "CORE_FAULT_CANCELED" : "ORPHAN_CANCELED") : "ERROR"; closedError = ex;
              if (!token.IsCancellationRequested) Emit(route.Process, route.Pid, route.Key.Remote.ToString(), route.Key.RemotePort, selected.Rule, actualAction, "FLOW_CLOSED " + DataplaneHealth.Describe(ex), false); }
            finally { diagnostic?.Close(closedReason, closedError); relayCancellation.TryRemove(route.Generation, out _); tracker.Closed(route); }
        }
    }
    private void Emit(string process, int pid, string destination, int port, string rule, string action, string result, bool fail)
    {
        try { log(new(DateTimeOffset.Now, process, pid, destination, port, rule, action, result, fail)); }
        catch (Exception ex) { networkDiagnostics?.SystemEvent("UI_LOG_CALLBACK_FAILED", "OBSERVER_ONLY", ex, runId, CoreWorker.Observer, CoreStage.LogCallback); }
    }
    private void SetRecovery(string state, string reason)
    { RecoveryState = state; networkDiagnostics?.RuntimeState(runId, state, reason); }
    private CoreFaultInfo FaultInfo(CoreWorker worker, CoreStage stage, Exception error) => new(DateTimeOffset.UtcNow, runId, worker, stage,
        error.GetType().FullName ?? error.GetType().Name, NetworkDiagnostics.ErrorCode(error), OpenCaptureHandles == 1 ? "OPEN" : "CLOSED",
        ListenerPort, Flows.ActiveFlows, ActiveSessions, "CORE_FAULT_CANCELED", error.HResult);
    private void SafeCleanup(Action cleanup, CoreStage stage)
    { try { cleanup(); } catch (Exception ex) { networkDiagnostics?.SystemEvent("CORE_CLEANUP_FAILED", stage.ToString(), ex, runId, CoreWorker.Shutdown, stage); } }
    private void SignalCoreFault(CoreWorker worker, CoreStage stage, Exception error, CancellationToken token)
    {
        lock (faultGate) {
            if (manualStopRequested != 0 || token.IsCancellationRequested || faultSignaled != 0) return;
            faultSignaled = 1; Health.Fault(error); RecoveryState = "MANUAL_RECOVERY_REQUIRED";
            networkDiagnostics?.CoreFault(FaultInfo(worker, stage, error));
            SetRecovery(RecoveryState, "CORE_FAULT_CANCELED");
        }
        // Shutdown receive before closing a SafeHandle: a blocking P/Invoke owns
        // a handle reference and Dispose alone need not unblock that worker.
        SafeCleanup(() => stop?.Cancel(), CoreStage.Stop);
        SafeCleanup(() => listener?.Stop(), CoreStage.Stop);
        SafeCleanup(() => handle?.Shutdown(), CoreStage.Stop);
        networkDiagnostics?.CoreFault(FaultInfo(worker, stage, error), afterCancellation: true);
        networkDiagnostics?.RouterStatus("FAULTED", ListenerPort, ActiveSessions, Health.UpstreamStatus);
    }
    private async Task MaintainAsync(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        try { while (await timer.WaitForNextTickAsync(token)) {
            try {
                var live = runtime.Snapshot().ToHashSet();
                networkDiagnostics?.ReconcileDirect(live);
                var orphaned = tracker.Collect(live);
                foreach (var flow in orphaned) if (relayCancellation.TryGetValue(flow.Generation, out var relay)) {
                    try { await relay.Stop.CancelAsync(); } catch (ObjectDisposedException) { }
                    Emit(flow.Process, flow.Pid, flow.Key.Remote.ToString(), flow.Key.RemotePort, flow.Rule, "CLOSE", "ORPHAN_RELAY_OS_ABSENT", false);
                }
                foreach (var relay in relayCancellation.Values) if (!tracker.IsActive(relay.Route)) {
                    try { await relay.Stop.CancelAsync(); } catch (ObjectDisposedException) { }
                }
                Health.Validate();
                networkDiagnostics?.RouterStatus(State.ToString(), ListenerPort, ActiveSessions, Health.UpstreamStatus);
                Emit("router", Environment.ProcessId, "", 0, "Diagnostics", "OBSERVE", Diagnostics, false);
            } catch (Exception ex) { Emit("router", Environment.ProcessId, "", 0, "Diagnostics", "OBSERVE", DataplaneHealth.Describe(ex), false); }
        } } catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }
    public async Task StopAsync()
    {
        await lifecycle.WaitAsync();
        try
        {
            if (stop is null) return;
            lock (faultGate) { manualStopRequested = 1; SetRecovery("STOPPING", "OWNER_STOP"); }
            try { await stop.CancelAsync(); }
            catch (Exception ex) { networkDiagnostics?.SystemEvent("ROUTER_STOP_CANCEL_CALLBACK_FAILED", "OWNER_STOP", ex, runId, CoreWorker.Shutdown, CoreStage.Stop); }
            SafeCleanup(() => listener?.Stop(), CoreStage.Stop);
            SafeCleanup(() => handle?.Shutdown(), CoreStage.Stop);
            try {
                using var shutdownDeadline = new CancellationTokenSource(runtime.ShutdownTimeout);
                var workers = new[] { packetTask, acceptTask, maintenanceTask }.Where(t => t is not null).Cast<Task>();
                // Accept must finish before taking the final handler snapshot.
                await Task.WhenAll(workers).WaitAsync(shutdownDeadline.Token);
                await Task.WhenAll(sessions.Values).WaitAsync(shutdownDeadline.Token);
                if(udp is not null)await udp.DisposeAsync().AsTask().WaitAsync(shutdownDeadline.Token);
            } catch (Exception ex) {
                shutdownIncomplete = true; Health.Fault(ex); RecoveryState = "BLOCKED_SHUTDOWN";
                networkDiagnostics?.CoreFault(FaultInfo(CoreWorker.Shutdown, CoreStage.Stop, ex) with { CancellationReason = "OWNER_STOP_TIMEOUT" });
                SetRecovery(RecoveryState, "OWNER_STOP_TIMEOUT");
                SafeCleanup(() => handle?.Dispose(), CoreStage.Cleanup);
                networkDiagnostics?.RouterStatus("FAULTED", ListenerPort, ActiveSessions, Health.UpstreamStatus);
                // Do not reset mappings, dispose CTS or lose worker references while
                // an old generation may still run. A new Start remains blocked.
                throw;
            }
            SafeCleanup(() => handle?.Dispose(), CoreStage.Cleanup);
            LastCaptureCloseAcknowledged=handle?.CloseAcknowledged;
            sessions.Clear(); handle = null; listener = null; packetTask = acceptTask = maintenanceTask = null;
            udp=null;
            stop.Dispose(); stop = null; Health.Stop(); tracker.Reset();
            networkDiagnostics?.CloseAll("OWNER_STOP"); SetRecovery("STOPPED", "OWNER_STOP_COMPLETED");
            networkDiagnostics?.RouterStatus("STOPPED", 0, 0, Health.UpstreamStatus);
            Emit("router", Environment.ProcessId, "", 0, "Stop", "DIRECT", "ROUTING_OFF", false);
        }
        finally { lifecycle.Release(); }
    }
    public async ValueTask DisposeAsync() { await StopAsync(); lifecycle.Dispose(); }
}



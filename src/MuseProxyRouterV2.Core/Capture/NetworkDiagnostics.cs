using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace MuseProxyRouterV2.Core.Capture;

// A closed metadata schema: never accepts payloads, HTTP headers or exception messages.
public sealed record DiagnosticEvent(DateTimeOffset Timestamp, string SessionId, string ConnectionId,
    string Event, string Process, int Pid, string LocalIp, int LocalPort, string TargetIp, int TargetPort,
    string Protocol, string Rule, string Path, string Outcome, string Error,
    long? SentBytes = null, long? ReceivedBytes = null, double? DurationMs = null, string ConnectionState = "UNKNOWN",
    string FailurePolicy = "UNKNOWN", int? ListenerPort = null, int? ActiveRelays = null, string Upstream = "UNKNOWN", string DnsAttribution = "UNKNOWN",
    string RunId = "UNKNOWN", string Worker = "UNKNOWN", string Stage = "UNKNOWN", string ExceptionType = "UNKNOWN",
    string CaptureHandle = "UNKNOWN", int? ActiveFlows = null, string CancellationReason = "UNKNOWN", string RecoveryState = "UNKNOWN", int? ExceptionHResult = null);
public sealed record DiagnosticOptions(string Directory, long MaxFileBytes = 1_048_576, int MaxFiles = 8,
    int RetentionDays = 7, int QueueCapacity = 4096);
public sealed record DiagnosticSnapshot(string SessionId, string RouterState, int ListenerPort,
    int ActiveRelays, int ActiveProxyConnections, long DirectFallbacks, string Upstream, long DroppedEvents, long WriteFailures,
    string LogDirectory, DiagnosticEvent[] Recent, DiagnosticEvent[] Failures,
    CoreFaultInfo? LastCoreFault, string RecoveryState, int AutomaticRecoveryAttempts, DateTimeOffset? LastSuccessfulForward);

public sealed class NetworkDiagnostics : IAsyncDisposable
{
    private sealed record Item(DiagnosticEvent? Event, TaskCompletionSource? Flush);
    private readonly DiagnosticOptions options;
    private readonly Channel<Item> queue;
    private readonly Channel<Item> critical = Channel.CreateBounded<Item>(32);
    private readonly Task writer;
    private readonly BoundedLogBuffer<DiagnosticEvent> recent = new(500);
    private readonly BoundedLogBuffer<DiagnosticEvent> failures = new(100);
    private readonly ConcurrentDictionary<string, DiagnosticConnection> active = new();
    private readonly ConcurrentDictionary<FlowKey, (int Pid, string Id)> correlation = new();
    private long dropped, writeFailures, fallbacks;
    private int disposed, listenerPort, relays;
    private string routerState = "STOPPED", upstream = "UNKNOWN";
    private readonly object stateGate = new();
    private CoreFaultInfo? lastCoreFault;
    private string recoveryState = "STOPPED", runId = "UNKNOWN";
    private long lastForwardTicks;
    public string SessionId { get; } = Guid.NewGuid().ToString("N");
    public static string DefaultDirectory => System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MuseProxyRouter", "Diagnostics");
    public NetworkDiagnostics(DiagnosticOptions options)
    {
        if (options.MaxFileBytes < 1024 || options.MaxFiles < 1 || options.RetentionDays < 1 || options.QueueCapacity < 1) throw new ArgumentOutOfRangeException(nameof(options));
        this.options = options;
        queue = Channel.CreateBounded<Item>(new BoundedChannelOptions(options.QueueCapacity) { FullMode = BoundedChannelFullMode.Wait, SingleReader = true });
        LoadCoreHistory();
        writer = Task.Run(WriteLoopAsync);
        SystemEvent("DIAGNOSTICS_STARTED", "METADATA_ONLY");
    }
    public DiagnosticSnapshot Snapshot() => new(SessionId, routerState, Volatile.Read(ref listenerPort),
        Volatile.Read(ref relays), active.Values.Count(c => c.ProxyEstablished), Interlocked.Read(ref fallbacks), upstream, Interlocked.Read(ref dropped),
        Interlocked.Read(ref writeFailures), options.Directory, recent.Snapshot(), failures.Snapshot(), LastCoreFault,
        recoveryState, 0, LastSuccessfulForward);
    public CoreFaultInfo? LastCoreFault { get { lock (stateGate) return lastCoreFault; } }
    private string CurrentFaultError => LastCoreFault is { } fault && fault.RunId == runId ? fault.Error : "CORE_FAULT_DETAILS_UNAVAILABLE";
    private void LoadCoreHistory()
    {
        // Historical evidence is displayed, never applied as health/restart policy
        // for a new instance. Read at most the journal's own bounded retention.
        try {
            var directory = Path.Combine(options.Directory, "CoreFaults"); if (!Directory.Exists(directory)) return;
            foreach (var path in Directory.GetFiles(directory, "core-*.jsonl").OrderByDescending(File.GetLastWriteTimeUtc).Take(Math.Min(4, options.MaxFiles))) {
                if (new FileInfo(path).Length > options.MaxFileBytes) continue;
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                while (reader.ReadLine() is { } line) {
                    DiagnosticEvent? e; try { e = JsonSerializer.Deserialize<DiagnosticEvent>(line); } catch (JsonException) { continue; }
                    if (e is null || e.Event != "CORE_WORKER_FAULT" || e.Error.Length > 100 || !e.Error.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') ||
                        e.ExceptionType.Length > 160 || !e.ExceptionType.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '+') ||
                        !Enum.TryParse<CoreWorker>(e.Worker, out var worker) || !Enum.TryParse<CoreStage>(e.Stage, out var stage)) continue;
                    if (lastCoreFault is null || e.Timestamp > lastCoreFault.Time) lastCoreFault = new(e.Timestamp, e.RunId, worker, stage,
                        e.ExceptionType, e.Error, e.CaptureHandle, e.ListenerPort ?? 0, e.ActiveFlows ?? 0, e.ActiveRelays ?? 0, e.CancellationReason, e.ExceptionHResult);
                }
            }
        } catch { Interlocked.Increment(ref dropped); } // unavailable history cannot affect routing
    }
    public DateTimeOffset? LastSuccessfulForward => Interlocked.Read(ref lastForwardTicks) is > 0 and var ticks ? new DateTimeOffset(ticks, TimeSpan.Zero) : null;
    public void Forwarded() => Interlocked.Exchange(ref lastForwardTicks, DateTimeOffset.UtcNow.Ticks);
    internal void Publish(DiagnosticEvent entry, bool priority = false)
    {
        // All producer operations are bounded and non-blocking; disk is worker-only.
        try {
            recent.Add(entry);
            if (entry.Error != "NONE" || entry.Outcome is "FAIL_OPEN_DIRECT" or "STRICT_PROXY_REJECTED") failures.Add(entry);
            if (entry.Outcome == "FAIL_OPEN_DIRECT") Interlocked.Increment(ref fallbacks);
            if (priority) {
                if (!critical.Writer.TryWrite(new(entry, null))) Interlocked.Increment(ref dropped);
                queue.Writer.TryWrite(new(null, null)); // wake an idle writer; a full queue is already awake
            } else if (!queue.Writer.TryWrite(new(entry, null))) Interlocked.Increment(ref dropped);
        } catch { Interlocked.Increment(ref dropped); }
    }
    public void SystemEvent(string name, string outcome, Exception? error = null, string runId = "UNKNOWN", CoreWorker? worker = null, CoreStage? stage = null) => Publish(new(
        DateTimeOffset.UtcNow, SessionId, "SYSTEM", name, "MuseProxyRouter.exe", Environment.ProcessId,
        "UNKNOWN", 0, "UNKNOWN", 0, "UNKNOWN", "UNKNOWN", "OBSERVATION", outcome, ErrorCode(error),
        RunId: runId, Worker: worker?.ToString() ?? "UNKNOWN", Stage: stage?.ToString() ?? "UNKNOWN", ExceptionType: error?.GetType().FullName ?? "UNKNOWN", ExceptionHResult: error?.HResult));
    public void RouterStatus(string state, int port, int count, string upstreamStatus)
    {
        var changed = routerState != state || listenerPort != port || relays != count || upstream != upstreamStatus;
        routerState = state; Volatile.Write(ref listenerPort, port); Volatile.Write(ref relays, count); upstream = upstreamStatus;
        if (changed) Publish(new(DateTimeOffset.UtcNow, SessionId, "SYSTEM", "ROUTER_STATUS", "MuseProxyRouter.exe", Environment.ProcessId,
            "UNKNOWN", 0, "UNKNOWN", 0, "UNKNOWN", "UNKNOWN", "OBSERVATION", state,
            state == "FAULTED" ? CurrentFaultError : "NONE",
            ListenerPort: port, ActiveRelays: count, Upstream: upstreamStatus, RunId: runId, RecoveryState: recoveryState));
    }
    public void RuntimeState(string id, string state, string reason)
    {
        runId = id; recoveryState = state;
        Publish(new(DateTimeOffset.UtcNow, SessionId, "SYSTEM", "RECOVERY_STATE", "MuseProxyRouter.exe", Environment.ProcessId,
            "UNKNOWN", 0, "UNKNOWN", 0, "UNKNOWN", "UNKNOWN", "OBSERVATION", state,
            state is "MANUAL_RECOVERY_REQUIRED" or "BLOCKED_SHUTDOWN" ? CurrentFaultError : "NONE",
            RunId: id, CancellationReason: reason, RecoveryState: state), priority: true);
    }
    public void CoreFault(CoreFaultInfo fault, bool afterCancellation = false)
    {
        lock (stateGate) if (!afterCancellation) lastCoreFault = fault;
        Publish(new(fault.Time, SessionId, "SYSTEM", afterCancellation ? "CORE_FAULT_CANCELED" : "CORE_WORKER_FAULT", "MuseProxyRouter.exe", Environment.ProcessId,
            "UNKNOWN", 0, "UNKNOWN", 0, "UNKNOWN", "UNKNOWN", "OBSERVATION", "FAULTED", fault.Error,
            ListenerPort: fault.ListenerPort, ActiveRelays: fault.ActiveRelays, RunId: fault.RunId, Worker: fault.Worker.ToString(), Stage: fault.Stage.ToString(),
            ExceptionType: fault.ExceptionType, CaptureHandle: fault.CaptureHandle, ActiveFlows: fault.ActiveFlows,
            CancellationReason: fault.CancellationReason, RecoveryState: recoveryState, ExceptionHResult: fault.HResult), priority: true);
    }
    public DiagnosticConnection Begin(FlowRoute route) {
        var connection = Begin(route.ConnectionId, route.Process, route.Pid,
        route.Key, route.Action.ToString(), route.Rule.StartsWith("FAIL_OPEN", StringComparison.Ordinal) ? route.Rule :
        route.Rule.StartsWith("STRICT_PROXY", StringComparison.Ordinal) || route.Rule is "UNKNOWN_REJECTED" or "KNOWN_UNCONFIGURED_DIRECT" or "KNOWN_CONFIGURED_DIRECT" or "VERIFIED_CONTROL_DIRECT" ? route.Rule : route.Preexisting ? "PREEXISTING" : "PROCESS_RULE", route.FailurePolicy.ToString());
        connection.Event("DNS_ROUTE_CONTEXT", "NUMERIC_OS_TARGET_HOSTNAME_UNKNOWN"); return connection;
    }
    public DiagnosticConnection Begin(string id, string process, int pid, FlowKey key, string decision, string reason = "PROCESS_RULE", string failurePolicy = "UNKNOWN")
    {
        // Discard stale metadata at the cap; never retire a real routing flow here.
        if (active.Count >= 16384) { if (active.FirstOrDefault().Value is { } oldest) oldest.Close("OBSERVATION_CAPACITY"); }
        var connection = active.GetOrAdd(id, _ => new DiagnosticConnection(this, id, process, pid, key, decision, reason, failurePolicy));
        correlation[key] = (pid, id);
        connection.Start(); return connection;
    }
    public DiagnosticConnection? Find(string id) => active.GetValueOrDefault(id);
    public string? CorrelationId(int pid, FlowKey key) => correlation.TryGetValue(key, out var match) && match.Pid == pid ? match.Id : null;
    internal void Remove(string id)
    {
        if (active.TryRemove(id, out var connection) && correlation.TryGetValue(connection.Key, out var match) && match.Id == id)
            ((ICollection<KeyValuePair<FlowKey, (int Pid, string Id)>>)correlation).Remove(new(connection.Key, match));
    }
    public void CloseAll(string reason) { foreach (var connection in active.Values) connection.Close(reason); }
    public void ReconcileDirect(IReadOnlySet<FlowKey> live)
    {
        foreach (var connection in active.Values) if (connection.Decision == "DIRECT" && !live.Contains(connection.Key)) connection.Close("OS_CONNECTION_ABSENT");
    }
    public void Observation(string id, string process, int pid, string local, int localPort, string remote, int remotePort,
        string protocol, string outcome, string state = "UNKNOWN") => Publish(new(DateTimeOffset.UtcNow, SessionId, id, "OS_OBSERVATION", SafeProcess(process), pid,
            SafeIp(local), localPort, SafeIp(remote), remotePort, protocol, "UNKNOWN", "UNKNOWN", outcome, "NONE", ConnectionState: state));
    public static string SafeIp(string value) => IPAddress.TryParse(value, out var address) ? address.ToString() : "UNKNOWN";
    public static string SafeProcess(string value) => System.IO.Path.GetFileName(value).Length <= 120 &&
        System.IO.Path.GetFileName(value).All(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' or ' ')
        ? System.IO.Path.GetFileName(value) : "UNKNOWN";
    public static string ErrorCode(Exception? exception)
    {
        if (exception is null) return "NONE";
        if (exception is ConnectRejectedException rejected) return "CONNECT_HTTP_" + rejected.Status;
        if (exception is OperationCanceledException) return "CANCELED_OR_TIMEOUT";
        if (exception is SocketException socket) return "SOCKET_" + socket.SocketErrorCode + "_" + socket.ErrorCode;
        if (exception.InnerException is SocketException inner) return "SOCKET_" + inner.SocketErrorCode + "_" + inner.ErrorCode;
        if (exception is System.ComponentModel.Win32Exception native) return "WIN32_" + native.NativeErrorCode;
        if (exception.InnerException is not null) return ErrorCode(exception.InnerException);
        return exception is IOException ? "IO_ERROR" : exception is UnauthorizedAccessException ? "ACCESS_DENIED" : "INTERNAL_ERROR";
    }
    private async Task WriteLoopAsync()
    {
        var coreJournal = new CoreFaultJournal(options, SessionId);
        StreamWriter? file = null; long size = 0; DateTime nextPrune = DateTime.MinValue; int serial = 0;
        async Task WriteCore(Item item) {
            if (item.Event is { } entry) { try { await coreJournal.WriteAsync(entry); } catch { Interlocked.Increment(ref writeFailures); } }
            await WriteItem(item);
        }
        async Task WriteItem(Item item) {
                try {
                    if (item.Event is { } entry) {
                        var line = JsonSerializer.Serialize(entry); var bytes = Encoding.UTF8.GetByteCount(line) + 1;
                        if (bytes > options.MaxFileBytes) { Interlocked.Increment(ref dropped); return; }
                        if (file is null || size + bytes > options.MaxFileBytes || DateTime.UtcNow >= nextPrune) {
                            if (file is not null) { await file.DisposeAsync(); file = null; }
                            Directory.CreateDirectory(options.Directory);
                            var existing = Directory.GetFiles(options.Directory, "network-*.jsonl").Select(p => new FileInfo(p)).OrderBy(f => f.LastWriteTimeUtc).ToList();
                            foreach (var old in existing.Where(f => f.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-options.RetentionDays)).ToArray()) { old.Delete(); existing.Remove(old); }
                            while (existing.Count >= options.MaxFiles) { existing[0].Delete(); existing.RemoveAt(0); }
                            var path = System.IO.Path.Combine(options.Directory, $"network-{DateTime.UtcNow:yyyyMMdd-HHmmssfff}-{SessionId}-{serial++}.jsonl");
                            file = new StreamWriter(new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read | FileShare.Delete), new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };
                            size = 0; nextPrune = DateTime.UtcNow.AddHours(1);
                        }
                        await file.WriteLineAsync(line); size += bytes;
                    }
                    if (item.Flush is not null) { if (file is not null) await file.FlushAsync(); item.Flush.TrySetResult(); }
                } catch {
                    Interlocked.Increment(ref writeFailures);
                    if (file is not null) { try { await file.DisposeAsync(); } catch { } file = null; }
                    // Logging failure never propagates to a routing caller.
                    item.Flush?.TrySetResult();
                }
        }
        try {
            await foreach (var item in queue.Reader.ReadAllAsync()) {
                while (critical.Reader.TryRead(out var urgent)) await WriteCore(urgent);
                await WriteItem(item);
            }
            while (critical.Reader.TryRead(out var urgent)) await WriteCore(urgent);
        } finally {
            try { await coreJournal.DisposeAsync(); } catch { Interlocked.Increment(ref writeFailures); }
            if (file is not null) { try { await file.DisposeAsync(); } catch { Interlocked.Increment(ref writeFailures); } }
        }
    }
    public async Task FlushAsync(CancellationToken token = default)
    {
        var signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await queue.Writer.WriteAsync(new(null, signal), token); await signal.Task.WaitAsync(token);
    }
    public string ExportReport()
    {
        // Per-export pseudonyms preserve correlations without exposing addresses or PIDs.
        var salt = RandomNumberGenerator.GetBytes(32);
        string Redact(string value) => value == "UNKNOWN" ? value : "id-" + Convert.ToHexString(HMACSHA256.HashData(salt, Encoding.UTF8.GetBytes(value)))[..12];
        DiagnosticEvent Clean(DiagnosticEvent e) => e with { LocalIp = Redact(e.LocalIp), TargetIp = Redact(e.TargetIp),
            Pid = 0, Path = e.Path.StartsWith("MUSE_PROXY", StringComparison.Ordinal) ? "MUSE_PROXY" : e.Path };
        var snapshot = Snapshot();
        return JsonSerializer.Serialize(new { SchemaVersion = 1, ExportedUtc = DateTimeOffset.UtcNow,
            snapshot.SessionId, snapshot.RouterState, snapshot.ListenerPort, snapshot.ActiveRelays, snapshot.ActiveProxyConnections, snapshot.DirectFallbacks,
            snapshot.Upstream, snapshot.DroppedEvents, snapshot.WriteFailures,
            snapshot.LastCoreFault, snapshot.RecoveryState, snapshot.AutomaticRecoveryAttempts, snapshot.LastSuccessfulForward,
            CaptureScope = "IPV4_TCP_ONLY",
            Limitations = "Metadata only. Public egress and HTTP/3 semantics UNKNOWN. IPv4 UDP data plane uses authenticated SOCKS5 associations; standalone OS UDP observations still lack remote attribution. IPv6, loopback and dedicated DNS policy unsupported. Fragmented/oversized UDP rejected. STRICT applies to captured IPv4 TCP/UDP; no live-capture acceptance claim. OS absence is not proof of leakage.",
            RecentConnections = snapshot.Recent.Select(Clean), RecentFailures = snapshot.Failures.Select(Clean)
        }, new JsonSerializerOptions { WriteIndented = true });
    }
    public string Summary()
    {
        var s = Snapshot(); return $"Router={s.RouterState}; Listener={s.ListenerPort}; ActiveRelays={s.ActiveRelays}; ActiveProxyConnections={s.ActiveProxyConnections}; DIRECT fallback={s.DirectFallbacks}; Upstream={s.Upstream}; Dropped={s.DroppedEvents}; WriteFailures={s.WriteFailures}; Capture=IPv4 TCP/UDP; IPv6/loopback/DNS policy=UNSUPPORTED; STRICT_PROXY scope=captured IPv4 TCP/UDP; HTTP3 live acceptance=UNVERIFIED\nRecovery={s.RecoveryState}; Auto recovery attempts={s.AutomaticRecoveryAttempts} (disabled); LastForward={s.LastSuccessfulForward:O}; LastCoreFault={s.LastCoreFault?.Time:O}; Worker={s.LastCoreFault?.Worker}; Stage={s.LastCoreFault?.Stage}; Error={s.LastCoreFault?.Error ?? "NONE"}; Type={s.LastCoreFault?.ExceptionType ?? "NONE"}";
    }
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        CloseAll("DIAGNOSTICS_STOPPED"); SystemEvent("DIAGNOSTICS_STOPPED", "STOPPED"); critical.Writer.TryComplete(); queue.Writer.TryComplete(); await writer;
    }
}

public sealed class DiagnosticConnection
{
    private readonly NetworkDiagnostics owner;
    private readonly string id, process, rule, failurePolicy;
    private readonly int pid;
    private readonly long started = System.Diagnostics.Stopwatch.GetTimestamp();
    private long sent, received;
    private int began, closed, measured;
    private string path;
    public FlowKey Key { get; }
    public string Decision { get; }
    public bool ProxyEstablished => Volatile.Read(ref closed) == 0 && path.StartsWith("MUSE_PROXY:", StringComparison.Ordinal);
    internal DiagnosticConnection(NetworkDiagnostics owner, string id, string process, int pid, FlowKey key, string decision, string rule, string failurePolicy)
    { this.owner = owner; this.id = id; this.process = NetworkDiagnostics.SafeProcess(process); this.pid = pid; Key = key; Decision = decision; this.rule = rule; this.failurePolicy = failurePolicy; path = decision == "DIRECT" ? "DIRECT_SELECTED" : "PROXY_SELECTED"; }
    internal void Start() { if (Interlocked.Exchange(ref began, 1) == 0) { Event("CONNECTION_SELECTED", Decision); if (rule.StartsWith("FAIL_OPEN", StringComparison.Ordinal)) Event("FALLBACK", "FAIL_OPEN_DIRECT"); } }
    public void Event(string name, string outcome, Exception? error = null) => owner.Publish(new(DateTimeOffset.UtcNow,
        owner.SessionId, id, name, process, pid, Key.Local.ToString(), Key.LocalPort, Key.Remote.ToString(), Key.RemotePort,
        Key.Local.AddressFamily == AddressFamily.InterNetworkV6 ? "TCP6" : "TCP4", rule, path, outcome, NetworkDiagnostics.ErrorCode(error),
        Volatile.Read(ref measured) != 0 ? Interlocked.Read(ref sent) : null,
        Volatile.Read(ref measured) != 0 ? Interlocked.Read(ref received) : null,
        System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds, FailurePolicy: failurePolicy, DnsAttribution: "OS_NUMERIC_TARGET_HOSTNAME_UNKNOWN"));
    public void ProxyConnected(string host, int port) { path = "MUSE_PROXY:" + NetworkDiagnostics.SafeIp(host) + ":" + port; Event("TUNNEL_ESTABLISHED", "CONNECTED"); }
    public void Fallback(Exception error) { path = "DIRECT_FALLBACK"; Event("FALLBACK", "FAIL_OPEN_DIRECT", error); }
    public void Bytes(bool fromClient, int count) { Volatile.Write(ref measured, 1); if (fromClient) Interlocked.Add(ref sent, count); else Interlocked.Add(ref received, count); }
    public void MeasureRelay() => Volatile.Write(ref measured, 1);
    public void Close(string reason, Exception? error = null) { if (Interlocked.Exchange(ref closed, 1) != 0) return; Event("CONNECTION_CLOSED", reason, error); owner.Remove(id); }
}

public sealed class ConnectRejectedException(int status) : IOException("CONNECT not accepted")
{ public int Status { get; } = status; }


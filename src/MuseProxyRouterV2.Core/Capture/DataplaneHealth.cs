using System.ComponentModel;
using System.Net.Sockets;

namespace MuseProxyRouterV2.Core.Capture;

public enum DataplaneState { STOPPED, STARTING, HEALTHY, DEGRADED, FAULTED }
public sealed class DataplaneHealth(TimeProvider? clock = null)
{
    private readonly object gate = new();
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private bool started;
    private string? fatal;
    private DateTimeOffset? packetInProgress;
    private long upstreamFailures;
    public long UpstreamFailOpenCount { get { lock (gate) return upstreamFailures; } }
    public DateTimeOffset? LastPacketActivity { get; private set; }
    public DateTimeOffset? LastForwardActivity { get; private set; }
    public DateTimeOffset? LastUpstreamSuccess { get; private set; }
    public DateTimeOffset? LastUpstreamFailure { get; private set; }
    public DateTimeOffset? LastHealthCheck { get; private set; }
    public DateTimeOffset? LastExternalEvent { get; private set; }
    public string? LastExternalEventName { get; private set; }
    public string? LastFatalError { get { lock (gate) return fatal; } }
    public void Start() { lock (gate) { started = true; fatal = null; packetInProgress = null; } }
    public void Stop() { lock (gate) started = false; }
    public void Fault(Exception error) { lock (gate) fatal = Describe(error); }
    public void Packet() { lock (gate) { LastPacketActivity = time.GetUtcNow(); packetInProgress = LastPacketActivity; } }
    public void PacketSent() { lock (gate) { LastForwardActivity = time.GetUtcNow(); packetInProgress = null; } }
    public void Forward() { lock (gate) LastForwardActivity = time.GetUtcNow(); }
    public void Upstream(bool success, bool directFallback = true) { lock (gate) { if (success) LastUpstreamSuccess = time.GetUtcNow(); else { LastUpstreamFailure = time.GetUtcNow(); if (directFallback) upstreamFailures++; } } }
    public void Validate() { lock (gate) LastHealthCheck = time.GetUtcNow(); }
    // Observation only; deliberately has no restart or resource-recreation action.
    public void ObserveEvent(string name) { lock (gate) { LastExternalEvent = time.GetUtcNow(); LastExternalEventName = name; } }
    public string UpstreamStatus
    {
        get { lock (gate) {
            if (LastUpstreamSuccess is null && LastUpstreamFailure is null) return "UNKNOWN";
            if (LastUpstreamFailure is { } failure && (LastUpstreamSuccess is null || failure >= LastUpstreamSuccess)) return "UNREACHABLE";
            return time.GetUtcNow() - LastUpstreamSuccess > TimeSpan.FromMinutes(2) ? "STALE" : "ONLINE_RECENT";
        } }
    }
    public TimeSpan? UpstreamStatusAge { get { lock (gate) { var last = LastUpstreamSuccess > LastUpstreamFailure ? LastUpstreamSuccess : LastUpstreamFailure ?? LastUpstreamSuccess; return last is { } value ? time.GetUtcNow() - value : null; } } }
    public string Diagnostics { get { lock (gate) return $"LastPacket={LastPacketActivity:O}; LastForward={LastForwardActivity:O}; Upstream={UpstreamStatus}; UpstreamAge={UpstreamStatusAge}; LastSuccess={LastUpstreamSuccess:O}; LastFailure={LastUpstreamFailure:O}; LastHealthValidation={LastHealthCheck:O}; LastEvent={LastExternalEventName}@{LastExternalEvent:O}; Fatal={fatal}"; } }
    public DataplaneState Evaluate(bool handle, Task? packet, Task? accept, bool listener, FlowStatistics flows)
    {
        lock (gate)
        {
            if (!started) return DataplaneState.STOPPED;
            if (fatal is not null) return DataplaneState.FAULTED;
            if (packet is null || accept is null) return DataplaneState.STARTING;
            if (!handle || !listener || packet.IsCompleted || accept.IsCompleted) return DataplaneState.FAULTED;
            // Idle Receive/Accept is normal; silence alone is never a fault.
            if (flows.ActiveFlows >= flows.FlowCapacity * .9 || UpstreamStatus == "UNREACHABLE" || packetInProgress is { } progress && time.GetUtcNow() - progress > TimeSpan.FromSeconds(30)) return DataplaneState.DEGRADED;
            return DataplaneState.HEALTHY;
        }
    }
    public static string Describe(Exception error)
    {
        var detail = error switch {
            SocketException socket => $"{socket.GetType().Name}; ErrorCode={socket.ErrorCode}; SocketErrorCode={socket.SocketErrorCode}",
            Win32Exception native => $"{native.GetType().Name}; NativeErrorCode={native.NativeErrorCode}",
            _ => $"{error.GetType().Name}; HResult={error.HResult}"
        };
        return error.InnerException is { } inner ? detail + " | inner: " + Describe(inner) : detail;
    }
}


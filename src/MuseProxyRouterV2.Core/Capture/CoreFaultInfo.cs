namespace MuseProxyRouterV2.Core.Capture;

public enum CoreWorker { Startup, Capture, Listener, Shutdown, Observer, Connection }
public enum CoreStage { Start, Receive, Parse, Route, Rewrite, Checksums, Send, Accept, Handle, Stop, LogCallback, Cleanup }
public sealed record CoreFaultInfo(DateTimeOffset Time, string RunId, CoreWorker Worker, CoreStage Stage,
    string ExceptionType, string Error, string CaptureHandle, int ListenerPort, int ActiveFlows, int ActiveRelays,
    string CancellationReason, int? HResult = null);


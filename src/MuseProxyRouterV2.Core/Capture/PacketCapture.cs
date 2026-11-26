using System.ComponentModel;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace MuseProxyRouterV2.Core.Capture;

// Internal seam for deterministic fault injection. Production always uses the
// existing WinDivert driver; tests can exercise the real Router without opening it.
internal interface IPacketCapture : IDisposable
{
    string Identity=>"MOCK";
    bool IsOpen { get; }
    bool? CloseAcknowledged=>null;
    uint Receive(byte[] packet, byte[] address);
    void Send(byte[] packet, uint length, byte[] address);
    void Checksums(byte[] packet, uint length, byte[] address);
    void Shutdown();
}

internal sealed class WinDivertCapture : IPacketCapture
{
    private readonly DivertHandle handle;
    public WinDivertCapture(string filter)
    {
        handle = Native.WinDivertOpen(filter, 0, 123, 0);
        if (handle.IsInvalid) { var error = Marshal.GetLastWin32Error(); handle.Dispose(); throw new Win32Exception(error); }
    }
    public bool IsOpen => !handle.IsClosed && !handle.IsInvalid;
    public bool? CloseAcknowledged=>handle.CloseAcknowledged;
    public string Identity=>IsOpen?handle.DangerousGetHandle().ToInt64().ToString("X"):"CLOSED";
    public uint Receive(byte[] packet, byte[] address)
    {
        if (!Native.WinDivertRecv(handle, packet, (uint)packet.Length, out var length, address)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return length;
    }
    public void Send(byte[] packet, uint length, byte[] address)
    { if (!Native.WinDivertSend(handle, packet, length, out _, address)) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    public void Checksums(byte[] packet, uint length, byte[] address)
    { if (!Native.WinDivertHelperCalcChecksums(packet, length, address, 0)) throw new IOException("Packet checksum failed"); }
    public void Shutdown() { if (IsOpen && !Native.WinDivertShutdown(handle, 1)) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    public void Dispose() => handle.Dispose();
}

internal sealed class RouterRuntime
{
    public Func<string, IPacketCapture> OpenCapture { get; init; } = filter => new WinDivertCapture(filter);
    public Func<TcpListener, CancellationToken, ValueTask<TcpClient>> Accept { get; init; } = (listener, token) => listener.AcceptTcpClientAsync(token);
    public Func<IEnumerable<FlowKey>> Snapshot { get; init; } = () => FlowTracker.Snapshot();
    public Func<FlowKey,VerifiedProcessIdentity> Identify {get;init;}=Native.Identity;
    public Func<FlowKey,VerifiedProcessIdentity> IdentifyUdp {get;init;}=Native.UdpIdentity;
    public TimeSpan UdpIdleTimeout {get;init;}=TimeSpan.FromSeconds(60);
    public bool RequiresAdministrator { get; init; } = true;
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(30);
}


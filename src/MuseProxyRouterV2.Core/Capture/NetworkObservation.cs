using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace MuseProxyRouterV2.Core.Capture;

public sealed record ObservedSocket(int Pid, string Process, string LocalIp, int LocalPort,
    string RemoteIp, int RemotePort, string Protocol, string State);

// IP Helper tables only. No packet capture, probes, DNS lookups or network changes.
public sealed class NetworkObservation : IAsyncDisposable
{
    [DllImport("iphlpapi.dll")] private static extern uint GetExtendedTcpTable(IntPtr table, ref uint size, bool ordered, int family, int tableClass, uint reserved);
    [DllImport("iphlpapi.dll")] private static extern uint GetExtendedUdpTable(IntPtr table, ref uint size, bool ordered, int family, int tableClass, uint reserved);
    private readonly NetworkDiagnostics diagnostics;
    private readonly Func<IReadOnlyCollection<string>> processes;
    private readonly Func<IReadOnlyCollection<ObservedSocket>> read;
    private readonly Dictionary<string, string> seen = [];
    private readonly Dictionary<string, string> states = [];
    private readonly object gate = new();
    private readonly CancellationTokenSource stop = new();
    private readonly Task worker;
    public NetworkObservation(NetworkDiagnostics diagnostics, Func<IReadOnlyCollection<string>> processes,
        Func<IReadOnlyCollection<ObservedSocket>>? read = null, TimeSpan? interval = null)
    {
        this.diagnostics = diagnostics; this.processes = processes; this.read = read ?? ReadWindows;
        worker = Task.Run(async () => {
            using var timer = new PeriodicTimer(interval ?? TimeSpan.FromSeconds(15));
            do { try { Observe(this.read()); } catch (Exception ex) { diagnostics.SystemEvent("OS_OBSERVATION_FAILED", "UNKNOWN", ex); } }
            while (await timer.WaitForNextTickAsync(stop.Token));
        });
    }
    public static string Classify(ObservedSocket row) => row.Protocol.StartsWith("UDP", StringComparison.Ordinal)
        ? row.LocalPort == 53 ? "LOCAL_DNS_ENDPOINT_REMOTE_UNKNOWN" : "UDP_REMOTE_UNKNOWN_QUIC_UNKNOWN"
        : row.Protocol == "TCP6" ? "IPV6_OUTSIDE_CAPTURE_PATH_UNKNOWN"
        : row.RemotePort == 53 ? "TCP_DNS_ENDPOINT_PATH_UNKNOWN" : "TCP_PATH_UNKNOWN";
    public void Observe(IReadOnlyCollection<ObservedSocket> sockets)
    {
        lock (gate) {
        var names = processes().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var current = new HashSet<string>();
        foreach (var row in sockets.Where(r => names.Contains(r.Process)).Take(4096)) {
            var key = $"{row.Pid}|{row.Protocol}|{row.LocalIp}|{row.LocalPort}|{row.RemoteIp}|{row.RemotePort}";
            current.Add(key);
            var correlated = row.Protocol is "TCP4" && IPAddress.TryParse(row.LocalIp,out var local) && IPAddress.TryParse(row.RemoteIp,out var remote)
                ? diagnostics.CorrelationId(row.Pid,new(local,row.LocalPort,remote,row.RemotePort)) : null;
            if (seen.ContainsKey(key) && states[key] == row.State && (correlated is null || correlated == seen[key])) continue;
            var id = correlated ?? (seen.TryGetValue(key, out var existing) ? existing : Guid.NewGuid().ToString("N")); seen[key] = id; states[key] = row.State;
            diagnostics.Observation(id, row.Process, row.Pid, row.LocalIp, row.LocalPort,
                row.RemoteIp, row.RemotePort, row.Protocol, correlated is null ? Classify(row) : "ROUTER_FLOW_CORRELATED", row.State);
        }
        foreach (var old in seen.Keys.Where(k => !current.Contains(k)).ToArray()) {
            diagnostics.Observation(seen[old], "UNKNOWN", 0, "UNKNOWN", 0, "UNKNOWN", 0, "UNKNOWN", "OS_ENDPOINT_NO_LONGER_OBSERVED"); seen.Remove(old); states.Remove(old);
        }
        }
    }
    public static IReadOnlyCollection<ObservedSocket> ReadWindows()
    {
        var result = new List<ObservedSocket>(); var names = new Dictionary<int, string>();
        string Name(int pid) {
            if (names.TryGetValue(pid, out var found)) return found;
            try { using var process = Process.GetProcessById(pid); return names[pid] = process.ProcessName + ".exe"; }
            catch { return names[pid] = "UNKNOWN"; }
        }
        foreach (var family in new[] { 2, 23 }) foreach (var udp in new[] { false, true }) {
            uint length = 0;
            uint Query(IntPtr table, ref uint size) => udp ? GetExtendedUdpTable(table, ref size, false, family, 1, 0) : GetExtendedTcpTable(table, ref size, false, family, 5, 0);
            if (Query(IntPtr.Zero, ref length) != 122 || length > 16 * 1024 * 1024) continue;
            var memory = Marshal.AllocHGlobal(checked((int)length));
            try {
                if (Query(memory, ref length) != 0) continue;
                var bytes = new byte[length]; Marshal.Copy(memory, bytes, 0, bytes.Length);
                int Int(int offset) => BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(offset, 4));
                int Port(int offset) => BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(offset, 2));
                var count = Int(0); var width = family == 2 ? udp ? 12 : 24 : udp ? 28 : 56;
                if (count < 0 || 4L + (long)count * width > bytes.Length) continue;
                for (var i = 0; i < Math.Min(count, 16384); i++) {
                    var row = 4 + i * width;
                    var pid = Int(row + (family == 2 ? udp ? 8 : 20 : udp ? 24 : 52));
                    string local, remote; int lp, rp, state;
                    if (family == 2) {
                        local = new IPAddress(bytes.AsSpan(row + (udp ? 0 : 4), 4)).ToString(); lp = Port(row + (udp ? 4 : 8));
                        remote = udp ? "UNKNOWN" : new IPAddress(bytes.AsSpan(row + 12, 4)).ToString(); rp = udp ? 0 : Port(row + 16); state = udp ? 0 : Int(row);
                    } else {
                        local = new IPAddress(bytes.AsSpan(row, 16), (uint)Int(row + 16)).ToString(); lp = Port(row + 20);
                        remote = udp ? "UNKNOWN" : new IPAddress(bytes.AsSpan(row + 24, 16), (uint)Int(row + 40)).ToString(); rp = udp ? 0 : Port(row + 44); state = udp ? 0 : Int(row + 48);
                    }
                    if (!udp && state is 2 or 1) continue;
                    result.Add(new(pid, Name(pid), local, lp, remote, rp, (udp ? "UDP" : "TCP") + (family == 2 ? "4" : "6"), udp ? "ENDPOINT_ONLY" : state.ToString()));
                }
            } finally { Marshal.FreeHGlobal(memory); }
        }
        return result;
    }
    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync(); try { await worker; } catch (OperationCanceledException) { } finally { stop.Dispose(); }
    }
}

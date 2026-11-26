using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Net.Sockets;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace MuseProxyRouterV2.Core.Capture;

internal sealed class DivertHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public DivertHandle() : base(true) { }
    public bool? CloseAcknowledged { get; private set; }
    protected override bool ReleaseHandle() { var closed=Native.WinDivertClose(handle); CloseAcknowledged=closed; return closed; }
}
internal static class Native
{
    static Native()
    {
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, (name, _, _) => name == "WinDivert.dll" ? NativeLibrary.Load(Path.Combine(AppContext.BaseDirectory, name)) : IntPtr.Zero);
    }
    internal static DivertHandle WinDivertOpen(string filter, int layer, short priority, ulong flags)
    { CaptureAuthorization.Demand(); return OpenNative(filter,layer,priority,flags | CaptureAuthorization.NoInstallFlag); }
    [DllImport("WinDivert.dll", EntryPoint="WinDivertOpen", CharSet = CharSet.Ansi, SetLastError = true)] private static extern DivertHandle OpenNative(string filter, int layer, short priority, ulong flags);
    [DllImport("WinDivert.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool WinDivertRecv(DivertHandle handle, [Out] byte[] packet, uint capacity, out uint length, [Out] byte[] address);
    [DllImport("WinDivert.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool WinDivertSend(DivertHandle handle, [In] byte[] packet, uint length, out uint sent, [In] byte[] address);
    [DllImport("WinDivert.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool WinDivertClose(IntPtr handle);
    [DllImport("WinDivert.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool WinDivertShutdown(DivertHandle handle, int how);
    [DllImport("WinDivert.dll")] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool WinDivertHelperCalcChecksums([In, Out] byte[] packet, uint length, [In, Out] byte[] address, ulong flags);
    [DllImport("WinDivert.dll",CharSet=CharSet.Ansi,SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool WinDivertHelperCompileFilter(string filter,int layer,IntPtr output,uint length,out IntPtr error,out uint position);
    [DllImport("WinDivert.dll",CharSet=CharSet.Ansi,SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] internal static extern bool WinDivertHelperEvalFilter(string filter,byte[] packet,uint length,byte[] address);
    [DllImport("iphlpapi.dll")] private static extern uint GetExtendedTcpTable(IntPtr table, ref uint size, bool ordered, int family, int tableClass, uint reserved);
    [DllImport("iphlpapi.dll")] private static extern uint GetExtendedUdpTable(IntPtr table,ref uint size,bool ordered,int family,int tableClass,uint reserved);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref int length);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetProcessTimes(IntPtr handle,out long creation,out long exit,out long kernel,out long user);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetPackageFullName(IntPtr process, ref uint length, StringBuilder name);
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicProcessInformation
    {
        public int ExitStatus;
        public IntPtr PebAddress;
        public UIntPtr AffinityMask;
        public int BasePriority;
        public UIntPtr ProcessId, ParentProcessId;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int QueryProcessInformation(IntPtr process, int informationClass,
        out BasicProcessInformation information, uint size, out uint returned);

    // UDP checks ownership per datagram. Read the parent from the exact child
    // handle instead of taking a system-wide snapshot or caching PID decisions.
    private static readonly Lazy<QueryProcessInformation?> QueryBasicProcess = new(() =>
    {
        if (!NativeLibrary.TryLoad("ntdll.dll", typeof(Native).Assembly, DllImportSearchPath.System32, out var library))
            return null;
        if (NativeLibrary.TryGetExport(library, "NtQueryInformationProcess", out var entry))
            return Marshal.GetDelegateForFunctionPointer<QueryProcessInformation>(entry);
        NativeLibrary.Free(library);
        return null;
    });
    internal static string? ProcessPath(int pid)
    {
        var handle = OpenProcess(0x1000, false, pid); if (handle == IntPtr.Zero) return null;
        try { var text = new StringBuilder(32768); var size = text.Capacity; return QueryFullProcessImageName(handle, 0, text, ref size) ? text.ToString() : null; }
        finally { CloseHandle(handle); }
    }
    internal static VerifiedProcessIdentity ReadProcessIdentity(int pid)
    {
        if(pid<=0)throw new InvalidOperationException("Process owner unavailable");
        var handle=OpenProcess(0x101000,false,pid); // QUERY_LIMITED_INFORMATION | SYNCHRONIZE
        if(handle==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
        try { return ReadProcessIdentity(handle, pid); }
        finally { CloseHandle(handle); }
    }

    private static VerifiedProcessIdentity ReadProcessIdentity(IntPtr handle, int pid)
    {
        if (!Alive(handle)) throw new InvalidOperationException("Process exited");
        var path = new StringBuilder(32768);
        var size = path.Capacity;
        if (!QueryFullProcessImageName(handle, 0, path, ref size)
            || !GetProcessTimes(handle, out var created, out _, out _, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (created <= 0 || !Alive(handle)) throw new InvalidOperationException("Process identity changed");
        return new(pid, created, System.IO.Path.GetFullPath(path.ToString()));
    }

    private static bool Alive(IntPtr process) => WaitForSingleObject(process, 0) == 258;

    // Called only after the ordinary owner check and an exact-path miss for a
    // configured Codex role. No process identity is retained across flows.
    internal static CodexOrigin ReadCodexOrigin(VerifiedProcessIdentity owner)
    {
        var image = CodexRuleIdentity.Image(owner.Path);
        if (image == CodexImage.None) return CodexOrigin.Unrelated;
        var child = OpenProcess(0x101000, false, owner.Pid);
        if (child == IntPtr.Zero) return CodexOrigin.Unavailable;
        try
        {
            if (!ReadProcessIdentity(child, owner.Pid).Same(owner)) return CodexOrigin.Unavailable;
            var origin = image == CodexImage.Desktop
                ? ReadDesktopPackage(child, owner.Path)
                : ReadBackendParent(child, owner);
            return Alive(child) ? origin : CodexOrigin.Unavailable;
        }
        catch (Exception error) when (error is Win32Exception or InvalidOperationException or ArgumentException)
        {
            return CodexOrigin.Unavailable;
        }
        finally { CloseHandle(child); }
    }

    private static CodexOrigin ReadDesktopPackage(IntPtr process, string path)
    {
        var expected = CodexRuleIdentity.DesktopPackageName(path);
        if (expected is null) return CodexOrigin.Unrelated;
        var name = new StringBuilder(256);
        var length = (uint)name.Capacity;
        var status = GetPackageFullName(process, ref length, name);
        if (status == 15700) return CodexOrigin.Unrelated; // APPMODEL_ERROR_NO_PACKAGE
        if (status != 0) return CodexOrigin.Unavailable;
        return name.ToString().Equals(expected, StringComparison.OrdinalIgnoreCase)
            ? CodexOrigin.Verified : CodexOrigin.Unrelated;
    }

    private static CodexOrigin ReadBackendParent(IntPtr childHandle, VerifiedProcessIdentity child)
    {
        var query = QueryBasicProcess.Value;
        var size = (uint)Marshal.SizeOf<BasicProcessInformation>();
        if (query is null || query(childHandle, 0, out var info, size, out var returned) != 0
            || returned != size || info.ProcessId.ToUInt64() != (uint)child.Pid || info.ExitStatus != 259)
            return CodexOrigin.Unavailable;
        var parentId = info.ParentProcessId.ToUInt64();
        if (parentId == 0 || parentId > int.MaxValue || parentId == (uint)child.Pid)
            return CodexOrigin.Unavailable;
        var parentPid = (int)parentId;
        var parent = OpenProcess(0x101000, false, parentPid);
        if (parent == IntPtr.Zero) return CodexOrigin.Unavailable;
        try
        {
            var identity = ReadProcessIdentity(parent, parentPid);
            if (!CodexRuleIdentity.ParentPredatesChild(identity.CreationTime, child.CreationTime))
                return CodexOrigin.Unavailable;
            var origin = ReadDesktopPackage(parent, identity.Path);
            return Alive(parent) ? origin : CodexOrigin.Unavailable;
        }
        finally { CloseHandle(parent); }
    }

    internal static VerifiedProcessIdentity Identity(FlowKey key) => VerifyIdentity(key,OwnerPid,ReadProcessIdentity);
    internal static VerifiedProcessIdentity UdpIdentity(FlowKey key)=>VerifyIdentity(key,UdpOwnerPid,ReadProcessIdentity);
    private static int UdpOwnerPid(FlowKey key)
    {
        uint size=0;if(!RoutingBoundary.Supported(key)||GetExtendedUdpTable(IntPtr.Zero,ref size,false,2,1,0)!=122||size>16*1024*1024)throw new InvalidOperationException("UDP owner table unavailable");
        var table=Marshal.AllocHGlobal(checked((int)size));
        try{var error=GetExtendedUdpTable(table,ref size,false,2,1,0);if(error!=0)throw new Win32Exception((int)error);var bytes=new byte[size];Marshal.Copy(table,bytes,0,bytes.Length);return UdpOwnerFromTable(key,bytes);}
        finally{Marshal.FreeHGlobal(table);}
    }
    internal static int UdpOwnerFromTable(FlowKey key,byte[] bytes)
    {
        if(bytes.Length<4)throw new InvalidOperationException("Invalid UDP table");var count=BinaryPrimitives.ReadInt32LittleEndian(bytes);
        if(count<0||4L+(long)count*12>bytes.Length)throw new InvalidOperationException("Invalid UDP table");
        var owners=new HashSet<int>();
        for(var i=0;i<count;i++){var row=bytes.AsSpan(4+i*12,12);var ip=new IPAddress(row[..4]);var port=BinaryPrimitives.ReadUInt16BigEndian(row[4..]);
            if(port==key.LocalPort&&(ip.Equals(IPAddress.Any)||ip.Equals(key.Local)))owners.Add(BinaryPrimitives.ReadInt32LittleEndian(row[8..]));}
        if(owners.Count!=1||owners.Single()<=0)throw new InvalidOperationException("UDP owner absent or ambiguous");return owners.Single();
    }
    internal static VerifiedProcessIdentity VerifyIdentity(FlowKey key,Func<FlowKey,int> owner,Func<int,VerifiedProcessIdentity> inspect)
    {
        var pid=owner(key);var first=inspect(pid);
        if(first.Pid!=pid||owner(key)!=pid)throw new InvalidOperationException("TCP owner changed");
        var second=inspect(pid);
        if(!first.Same(second))throw new InvalidOperationException("Process lifetime changed");
        return second;
    }
    private static int OwnerPid(FlowKey key)
    {
        if (!RoutingBoundary.Supported(key)) throw new NotSupportedException("IPv4 TCP only");
        const int family = 2;
        uint size = 0;
        if (GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 5, 0) != 122 || size > 16 * 1024 * 1024) throw new Win32Exception("TCP owner table unavailable");
        var table = Marshal.AllocHGlobal(checked((int)size));
        try
        {
            var error = GetExtendedTcpTable(table, ref size, false, family, 5, 0);
            if (error != 0) throw new Win32Exception((int)error);
            var bytes = new byte[size]; Marshal.Copy(table, bytes, 0, bytes.Length);
            var count = Marshal.ReadInt32(table);
            const int width = 24;
            if (count < 0 || 4L + (long)count * width > bytes.Length) throw new InvalidOperationException("Invalid TCP owner table");
            for (var i = 0; i < count; i++)
            {
                var row = bytes.AsSpan(4 + i * width, width);
                var local = new IPAddress(row.Slice(4, 4));
                var remote = new IPAddress(row.Slice(12,4));
                var lp = BinaryPrimitives.ReadUInt16BigEndian(row[8..]);
                var rp = BinaryPrimitives.ReadUInt16BigEndian(row[16..]);
                if (local.Equals(key.Local) && remote.Equals(key.Remote) && lp == key.LocalPort && rp == key.RemotePort)
                {
                    var pid = BinaryPrimitives.ReadInt32LittleEndian(row[20..]);
                    if(pid<=0)throw new InvalidOperationException("TCP owner unavailable");
                    return pid;
                }
            }
            throw new InvalidOperationException("TCP owner was not found");
        }
        finally { Marshal.FreeHGlobal(table); }
    }
}
public sealed class TcpPacket
{
    public byte[] Bytes { get; }
    public int Offset { get; }
    public FlowKey Key { get; }
    public bool Syn => (Bytes[Offset + 13] & 2) != 0;
    public bool Ack => (Bytes[Offset + 13] & 16) != 0;
    public bool Rst => (Bytes[Offset + 13] & 4) != 0;
    public bool Fin => (Bytes[Offset + 13] & 1) != 0;
    public uint Sequence => BinaryPrimitives.ReadUInt32BigEndian(Bytes.AsSpan(Offset + 4));
    private TcpPacket(byte[] bytes, int offset, FlowKey key) { Bytes = bytes; Offset = offset; Key = key; }
    public static TcpPacket? Parse(byte[] bytes, int length)
    {
        if (length > bytes.Length || length < 40) return null;
        int offset, source, destination, width;
        var packetEnd = length;
        if (bytes[0] >> 4 == 4) {
            if (bytes[9] != 6 || (BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(6)) & 0x3fff) != 0) return null;
            offset = (bytes[0] & 15) * 4; source = 12; destination = 16; width = 4;
            if (offset < 20 || BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(2)) > length) return null;
        } else return null;
        if (offset + 20 > packetEnd || (bytes[offset + 12] >> 4) < 5 || offset + (bytes[offset + 12] >> 4) * 4 > packetEnd) return null;
        return new(bytes, offset, new(new IPAddress(bytes.AsSpan(source, width)), BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(offset)), new IPAddress(bytes.AsSpan(destination, width)), BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(offset + 2))));
    }
    public void Redirect(int relayPort, byte[] address)
    {
        // Swap source/destination and inject inbound so local TCP accepts a
        // transparent peer with the original remote IP and original source port.
        if (!IPAddress.IsLoopback(Key.Local)) { SwapAddresses(); SetOutbound(address, false); }
        else IPAddress.Loopback.GetAddressBytes().CopyTo(Bytes, 16);
        BinaryPrimitives.WriteUInt16BigEndian(Bytes.AsSpan(Offset + 2), checked((ushort)relayPort));
    }
    public void Restore(FlowRoute route, byte[] address)
    {
        BinaryPrimitives.WriteUInt16BigEndian(Bytes.AsSpan(Offset), checked((ushort)route.Key.RemotePort));
        if (!IPAddress.IsLoopback(route.Key.Local)) { SwapAddresses(); SetOutbound(address, false); }
        else route.Key.Remote.GetAddressBytes().CopyTo(Bytes, 12);
    }
    private void SwapAddresses() { for (var i = 0; i < 4; i++) (Bytes[12 + i], Bytes[16 + i]) = (Bytes[16 + i], Bytes[12 + i]); }
    private static void SetOutbound(byte[] address, bool value)
    {
        var flags = BinaryPrimitives.ReadUInt32LittleEndian(address.AsSpan(8));
        flags = value ? flags | (1u << 17) : flags & ~(1u << 17);
        BinaryPrimitives.WriteUInt32LittleEndian(address.AsSpan(8), flags);
    }
}


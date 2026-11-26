using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace MuseProxyRouterV2.Core.Capture;

/// <summary>One immutable IPv4 TCP test tuple, not process-level kernel filtering.</summary>
public sealed record ExactTestScope(string LocalAddress,int LocalPort,string RemoteAddress,int RemotePort)
{
    [System.Text.Json.Serialization.JsonIgnore] public FlowKey Key=>new(IPAddress.Parse(LocalAddress),LocalPort,IPAddress.Parse(RemoteAddress),RemotePort);
    public void Validate()
    {
        if(!IPAddress.TryParse(LocalAddress,out var local)||!IPAddress.TryParse(RemoteAddress,out var remote)||
            local.AddressFamily!=AddressFamily.InterNetwork||remote.AddressFamily!=AddressFamily.InterNetwork||
            local.ToString()!=LocalAddress||remote.ToString()!=RemoteAddress||IPAddress.IsLoopback(local)||
            local.Equals(IPAddress.Any)||local.ToString()=="192.168.170.134"||RoutingBoundary.LocalControl(remote)||remote.Equals(IPAddress.Any)||
            LocalPort is <1024 or >65535||RemotePort is <1 or >65535||
            LocalPort is 10808 or 20808||RemotePort is 10808 or 20808||local.Equals(remote))
            throw new InvalidDataException("测试必须是唯一、非回环、非上游的 IPv4 TCP 五元组。");
    }
    public string Generate(int relayPort)
    {
        Validate();
        if(relayPort is <1024 or >65535||relayPort==LocalPort||relayPort is 10808 or 20808)
            throw new InvalidDataException("测试中继端口与客户端或代理入口冲突。");
        // Redirect swaps IPs and injects inbound. Relay's outbound response uses
        // local->original-remote, relay-port->client-port; Restore injects inbound.
        // Neither normal loopback control traffic nor original target responses are captured.
        return $"ip and tcp and not fragment and not impostor and outbound and not loopback and " +
            $"ip.SrcAddr == {LocalAddress} and ip.DstAddr == {RemoteAddress} and " +
            $"((tcp.SrcPort == {LocalPort} and tcp.DstPort == {RemotePort}) or " +
            $"(tcp.SrcPort == {relayPort} and tcp.DstPort == {LocalPort}))";
    }
    public bool Contains(FlowKey key,int relayPort,bool outbound,bool loopback,bool fragment=false,bool impostor=false)
    {Generate(relayPort);return outbound&&!loopback&&!fragment&&!impostor&&key.Local.Equals(Key.Local)&&key.Remote.Equals(Key.Remote)&&
        (key.LocalPort==LocalPort&&key.RemotePort==RemotePort||key.LocalPort==relayPort&&key.RemotePort==LocalPort);}
}

/// <summary>Pure DLL filter compilation/evaluation, never opens any WinDivert layer.</summary>
public static class CaptureFilterValidation
{
    public static void Compile(string filter)
    {
        if(!Native.WinDivertHelperCompileFilter(filter,0,IntPtr.Zero,0,out var error,out var position))
            throw new InvalidDataException("WinDivert filter invalid at "+position+": "+Marshal.PtrToStringAnsi(error));
    }
    public static bool Evaluate(string filter,byte[] packet,byte[] address)
    {
        Compile(filter);Marshal.SetLastPInvokeError(0);
        bool result=Native.WinDivertHelperEvalFilter(filter,packet,(uint)packet.Length,address);
        int error=Marshal.GetLastPInvokeError();if(!result&&error!=0)throw new System.ComponentModel.Win32Exception(error);
        return result;
    }
}

using System.Net;

namespace MuseProxyRouterV2.Core.Capture;

public static class RoutingBoundary
{
    // Local control sockets (including a running local system proxy) must never
    // be sent to the VM's different loopback namespace. No DNS lookup is used.
    public static bool Supported(FlowKey key) =>
        key.Local.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
        key.Remote.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
    public static bool LocalControl(IPAddress destination)
    {
        if(IPAddress.IsLoopback(destination)) return true;
        var b=destination.GetAddressBytes();
        return b.Length==4&&(b[0]==10||b[0]==192&&b[1]==168||b[0]==172&&b[1]>=16&&b[1]<=31||b[0]==169&&b[1]==254||b[0]>=224);
    }
}


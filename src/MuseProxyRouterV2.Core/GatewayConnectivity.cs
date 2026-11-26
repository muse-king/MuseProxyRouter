using System.Net;
using System.Net.Sockets;
namespace MuseProxyRouterV2.Core;

public sealed record GatewayConnectivity(GatewayLine Line,bool TcpReachable,string Status)
{
    public static async Task<GatewayConnectivity> ProbeAsync(GatewayLine line,CancellationToken token=default)
        => await ProbeEndpointAsync(line,DualLineRouting.Address(line),15335,token);
    internal static async Task<GatewayConnectivity> ProbeEndpointAsync(GatewayLine line,string address,int port,CancellationToken token=default)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(3));
        using var client=new TcpClient(AddressFamily.InterNetwork);
        try {
            // Direct numeric socket: no system proxy or DNS configuration is consulted.
            await client.ConnectAsync(IPAddress.Parse(address),port,timeout.Token);
            return new(line,true,"TCP 可达 · 尚未验证认证/HTTPS");
        } catch(OperationCanceledException) when(!token.IsCancellationRequested) {
            return new(line,false,"TCP 超时 · 远端线路不可用");
        } catch(SocketException error) {
            return new(line,false,$"TCP 不可达 · {error.SocketErrorCode}");
        }
    }
}

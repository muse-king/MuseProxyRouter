using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace MuseProxyRouterV2.Core.Capture;

internal sealed record UdpGateway(IPAddress Address,int Port,GatewayCredential Credential);

// Router-owned SOCKS5 UDP association; TCP/Xray's HTTP CONNECT path is unchanged.
internal sealed class SocksUdpAssociation : IDisposable
{
    private readonly TcpClient control;
    private readonly Socket udp;
    internal IPEndPoint LocalEndpoint=>(IPEndPoint)udp.LocalEndPoint!;
    private SocksUdpAssociation(TcpClient control,Socket udp){this.control=control;this.udp=udp;}
    internal static async Task<SocksUdpAssociation> OpenAsync(UdpGateway gateway,CancellationToken token)
    {
        var tcp=new TcpClient(AddressFamily.InterNetwork);Socket? udp=null;
        try {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);deadline.CancelAfter(TimeSpan.FromSeconds(4));var t=deadline.Token;
            if(gateway.Address.AddressFamily!=AddressFamily.InterNetwork||gateway.Port is <1 or >65535)throw new InvalidDataException("UDP gateway must be IPv4");
            await tcp.ConnectAsync(gateway.Address,gateway.Port,t);
            udp=new(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);
            udp.Bind(new IPEndPoint(((IPEndPoint)tcp.Client.LocalEndPoint!).Address,0));
            var stream=tcp.GetStream();await stream.WriteAsync(new byte[]{5,1,2},t);var response=new byte[2];await stream.ReadExactlyAsync(response,t);
            if(response[0]!=5||response[1]!=2)throw new IOException("SOCKS authentication required");
            if(Encoding.UTF8.GetByteCount(gateway.Credential.User) is <1 or >255||Encoding.UTF8.GetByteCount(gateway.Credential.Password) is <1 or >255)throw new InvalidDataException("SOCKS credential lengths invalid");
            var user=Encoding.UTF8.GetBytes(gateway.Credential.User);var password=Encoding.UTF8.GetBytes(gateway.Credential.Password);
            var auth=new byte[3+user.Length+password.Length];auth[0]=1;auth[1]=(byte)user.Length;user.CopyTo(auth,2);auth[2+user.Length]=(byte)password.Length;password.CopyTo(auth,3+user.Length);
            try {await stream.WriteAsync(auth,t);} finally {Array.Clear(auth);Array.Clear(user);Array.Clear(password);}
            await stream.ReadExactlyAsync(response,t);if(response[0]!=1||response[1]!=0)throw new IOException("SOCKS authentication rejected");
            var local=(IPEndPoint)udp.LocalEndPoint!;var request=new byte[]{5,3,0,1,0,0,0,0,0,0};local.Address.GetAddressBytes().CopyTo(request,4);BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(8),(ushort)local.Port);
            await stream.WriteAsync(request,t);var header=new byte[4];await stream.ReadExactlyAsync(header,t);
            if(header[0]!=5||header[1]!=0||header[2]!=0||header[3]!=1)throw new IOException("IPv4 UDP association rejected");
            var bind=new byte[6];await stream.ReadExactlyAsync(bind,t);var ip=new IPAddress(bind.AsSpan(0,4));var port=BinaryPrimitives.ReadUInt16BigEndian(bind.AsSpan(4));
            if(ip.Equals(IPAddress.Any))ip=gateway.Address;
            if(!ip.Equals(gateway.Address)||port==0)throw new IOException("Untrusted UDP relay endpoint");
            udp.Connect(new IPEndPoint(ip,port)); // only this authenticated relay may send datagrams.
            return new(tcp,udp);
        } catch {tcp.Dispose();udp?.Dispose();throw;}
    }
    internal async Task SendAsync(IPEndPoint target,byte[] payload,CancellationToken token)
    {
        if(payload.Length>65497)throw new InvalidDataException("UDP payload too large");
        var packet=new byte[10+payload.Length];packet[3]=1;target.Address.GetAddressBytes().CopyTo(packet,4);BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(8),(ushort)target.Port);payload.CopyTo(packet,10);
        if(await udp.SendAsync(packet,SocketFlags.None,token)!=packet.Length)throw new IOException("Incomplete UDP send");
    }
    internal async Task<(IPEndPoint Source,byte[] Payload)?> ReceiveAsync(CancellationToken token)
    {
        var bytes=new byte[65535];var n=await udp.ReceiveAsync(bytes,SocketFlags.None,token);
        if(n<10||bytes[0]!=0||bytes[1]!=0||bytes[2]!=0||bytes[3]!=1)return null;
        return (new(new IPAddress(bytes.AsSpan(4,4)),BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(8))),bytes.AsSpan(10,n-10).ToArray());
    }
    internal async Task WatchControlAsync(CancellationToken token)
    {await control.GetStream().ReadAsync(new byte[1],token);throw new IOException("UDP control association ended");}
    public void Dispose(){control.Dispose();udp.Dispose();}
}

using System.Buffers.Binary;
using System.Net;

namespace MuseProxyRouterV2.Core.Capture;

internal sealed record UdpPacket(FlowKey Key,byte[] Payload,byte[] Address)
{
    internal static bool IsUdp(byte[] bytes,int length)=>length>=20 && bytes[0]>>4==4 && bytes[9]==17;
    internal static UdpPacket? Parse(byte[] bytes,int length,byte[] address)
    {
        if(length>bytes.Length||!IsUdp(bytes,length))return null;
        var offset=(bytes[0]&15)*4;var total=BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(2));
        // No silent fragment passthrough. UDP SOCKS framing adds ten bytes.
        if(offset<20||total>length||total<offset+8||(BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(6))&0x3fff)!=0)return null;
        var udpLength=BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(offset+4));
        if(udpLength<8||offset+udpLength!=total||udpLength-8>65497)return null;
        var source=BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(offset));var target=BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(offset+2));
        if(source==0||target==0)return null;
        return new(new(new IPAddress(bytes.AsSpan(12,4)),source,new IPAddress(bytes.AsSpan(16,4)),target),bytes.AsSpan(offset+8,udpLength-8).ToArray(),address.ToArray());
    }
    internal byte[] Reply(byte[] payload)
    {
        if(payload.Length>65507)throw new InvalidDataException("UDP reply too large");
        var packet=new byte[28+payload.Length];packet[0]=0x45;packet[8]=64;packet[9]=17;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2),checked((ushort)packet.Length));
        Key.Remote.GetAddressBytes().CopyTo(packet,12);Key.Local.GetAddressBytes().CopyTo(packet,16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20),(ushort)Key.RemotePort);BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22),(ushort)Key.LocalPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(24),checked((ushort)(8+payload.Length)));payload.CopyTo(packet,28);return packet;
    }
    internal byte[] InboundAddress()
    {
        var address=Address.ToArray();var flags=BinaryPrimitives.ReadUInt32LittleEndian(address.AsSpan(8));
        BinaryPrimitives.WriteUInt32LittleEndian(address.AsSpan(8),flags&~(1u<<17));return address;
    }
}

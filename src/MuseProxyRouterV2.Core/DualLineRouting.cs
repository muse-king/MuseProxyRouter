using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MuseProxyRouterV2.Core;

[JsonConverter(typeof(JsonStringEnumConverter<GatewayLine>))]
public enum GatewayLine { Legacy, A, B }

// Only loopback transport selection is added. Packet capture and SOCKS remain in existing engines.
public static class DualLineRouting
{
    public const int DesktopLegacyPort=20828;
    public static int[] Ports => [XrayConfiguration.Port,20818,20819];
    public static string Address(GatewayLine line)=>line switch
    {
        GatewayLine.A=>Gateway01.Address,
        GatewayLine.B=>"192.168.170.11",
        _=>throw new InvalidDataException("Credential requires an explicit gateway identity.")
    };
    public static (string Host,int Port) Endpoint(Capture.RouterConfig config,GatewayLine line)
    {
        if(config.GatewayEndpoints is not null)
            return config.GatewayEndpoints.TryGetValue(line==GatewayLine.Legacy?GatewayLine.A:line,out var port)
                ? ("127.0.0.1",port) : throw new InvalidDataException("线路不在启动快照中；禁止回退。");
        return line switch
    {
        GatewayLine.Legacy=>(config.ProxyHost,config.ProxyPort),
        GatewayLine.A=>("127.0.0.1",20818),
        GatewayLine.B=>("127.0.0.1",20819),
        _=>throw new InvalidDataException("Unknown gateway line; no connection opened.")
        };
    }
    public static bool PortFree(int port)=>!IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x=>x.Port==port)
        &&!IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners().Any(x=>x.Port==port);
    public static string Generate(GatewayCredential a,GatewayCredential b,int legacyPort=XrayConfiguration.Port)
    {
        if(legacyPort is not (XrayConfiguration.Port or DesktopLegacyPort))throw new InvalidDataException("Unsupported local endpoint.");
        foreach(var c in new[]{a,b})
            if(c is null||string.IsNullOrEmpty(c.User)||string.IsNullOrEmpty(c.Password))throw new InvalidDataException("Both gateway credentials are required.");
        return JsonSerializer.Serialize(new
        {
            log=new{loglevel="none"},
            inbounds=new[]{legacyPort,20818,20819}.Select((port,i)=>new{tag=new[]{"legacy","line-a","line-b"}[i],listen="127.0.0.1",port,protocol="http",settings=new{}}).ToArray(),
            outbounds=new object[]{new{tag="reject",protocol="blackhole",settings=new{}},
                new{tag="gateway-a",protocol="socks",settings=new{address=Address(GatewayLine.A),port=15335,user=a.User,pass=a.Password}},
                new{tag="gateway-b",protocol="socks",settings=new{address=Address(GatewayLine.B),port=15335,user=b.User,pass=b.Password}}},
            routing=new{rules=new[]{
                new{type="field",inboundTag=new[]{"legacy","line-a"},outboundTag="gateway-a"},
                new{type="field",inboundTag=new[]{"line-b"},outboundTag="gateway-b"}}}
        });
    }
}

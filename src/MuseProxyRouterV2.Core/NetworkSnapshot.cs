using System.Text.Json;
namespace MuseProxyRouterV2.Core;
public static class NetworkSnapshot
{
    /// <summary>Normalizes only read-only Windows snapshot fields; never infers resource ownership.</summary>
    public static NetworkResource[] ReadWindowsJson(string path)
    {
        using var doc=JsonDocument.Parse(File.ReadAllBytes(path));var resources=new List<NetworkResource>();
        foreach(var item in doc.RootElement.GetProperty("Routes").EnumerateArray())
        {
            string id=string.Join('|',new[]{"InterfaceIndex","DestinationPrefix","NextHop","PolicyStore"}.Select(x=>item.GetProperty(x).ToString()));
            resources.Add(new("Route",id,item.GetRawText()));
        }
        foreach(var item in doc.RootElement.GetProperty("Dns").EnumerateArray())
            resources.Add(new("Dns",item.GetProperty("InterfaceIndex")+"|"+item.GetProperty("AddressFamily"),item.GetRawText()));
        foreach(var item in doc.RootElement.GetProperty("Adapters").EnumerateArray())
            resources.Add(new("Adapter",item.GetProperty("InterfaceGuid").ToString(),item.GetRawText()));
        resources.Add(new("Proxy","CurrentUser",doc.RootElement.GetProperty("Proxy").GetRawText()));
        return resources.ToArray();
    }
}

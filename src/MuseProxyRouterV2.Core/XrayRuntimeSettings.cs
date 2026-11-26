using System.Text.Json;
namespace MuseProxyRouterV2.Core;
public sealed record XrayRuntimeSettings(string ExePath,string Sha256,string SecretsPath,string? GatewayBSecretsPath=null)
{
    [System.Text.Json.Serialization.JsonIgnore] public GatewayRuntimePlan? RuntimePlan {get;init;}
    public static XrayRuntimeSettings Load(string path)
    {
        var settings=JsonSerializer.Deserialize<XrayRuntimeSettings>(File.ReadAllBytes(path))??throw new InvalidDataException("核心设置为空。");
        if((settings.GatewayBSecretsPath is not null && !Path.IsPathFullyQualified(settings.GatewayBSecretsPath))||!Path.IsPathFullyQualified(settings.ExePath)||!Path.IsPathFullyQualified(settings.SecretsPath)||settings.Sha256.Length!=64)
            throw new InvalidDataException("核心设置需要绝对路径与SHA-256。");
        return settings;
    }
}

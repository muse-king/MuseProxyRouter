using System.Security.Cryptography;
using System.Text.Json;
namespace MuseProxyRouterV2.Core;
public sealed class RecoveryJournal(string directory)
{
    public string SaveManifest(RecoveryManifest manifest)
    {
        Directory.CreateDirectory(directory);byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(manifest);
        using var file=new FileStream(Path.Combine(directory,"manifest.json"),FileMode.CreateNew,FileAccess.Write,FileShare.Read);
        file.Write(bytes);file.Flush(true);return Convert.ToHexString(SHA256.HashData(bytes));
    }
    public RecoveryManifest LoadManifest(string expectedDigest)
    {
        byte[] bytes=File.ReadAllBytes(Path.Combine(directory,"manifest.json"));
        if(!Convert.ToHexString(SHA256.HashData(bytes)).Equals(expectedDigest,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("恢复清单校验失败。");
        return JsonSerializer.Deserialize<RecoveryManifest>(bytes)??throw new InvalidDataException();
    }
    public void Checkpoint(string key,string phase)
    {
        Directory.CreateDirectory(directory);
        byte[] bytes=System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new{Time=DateTimeOffset.UtcNow,Key=key,Phase=phase})+Environment.NewLine);
        using var file=new FileStream(Path.Combine(directory,"progress.jsonl"),FileMode.Append,FileAccess.Write,FileShare.Read);
        file.Write(bytes);file.Flush(true);
    }
}

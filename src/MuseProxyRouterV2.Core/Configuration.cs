using System.Text.Json;
using System.Text.Json.Serialization;

namespace MuseProxyRouterV2.Core;

public sealed class ProcessRule
{
    public string ProcessName { get; set; }="";
    public GatewayLine Line { get; set; }
    public bool Enabled { get; set; }=true;
}
public sealed class ProxyTarget
{
    public string Host { get; set; }="127.0.0.1";
    public int Port { get; set; }=10808;
}
public sealed class Configuration
{
    public int Version { get; set; }=1;
    public bool Enabled { get; set; }
    public bool RunAtLogin { get; set; }
    public ProxyTarget ProxyTarget { get; set; }=new();
    public List<ProcessRule> ProcessRules { get; set; }=[];
    public static Configuration Default()=>new(){ProcessRules=new[]{"ChatGPT.exe","codex.exe","codex-code-mode-host.exe","chrome.exe"}.Select(n=>new ProcessRule{ProcessName=n}).ToList()};
    public void Validate()
    {
        if(Version!=1||ProxyTarget is null||ProxyTarget.Host!="127.0.0.1"||ProxyTarget.Port!=10808||ProcessRules is null||ProcessRules.Count>256)
            throw new InvalidDataException("配置必须使用 127.0.0.1:10808。");
        var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var r in ProcessRules)
            if(r is null||!Enum.IsDefined(r.Line)||string.IsNullOrWhiteSpace(r.ProcessName)||r.ProcessName!=Path.GetFileName(r.ProcessName)||!r.ProcessName.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)||r.ProcessName.IndexOfAny(Path.GetInvalidFileNameChars())>=0||!names.Add(r.ProcessName))
                throw new InvalidDataException("规则必须是唯一、完整的 EXE 文件名。");
    }
}
public sealed class ConfigurationStore(string path)
{
    public string PathName { get; }=Path.GetFullPath(path);
    private static readonly JsonSerializerOptions Options=new(){WriteIndented=true,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow};
    public Configuration LoadOrCreate()
    {
        try
        {
            using var f=new FileStream(PathName,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(f.Length>1024*1024)throw new InvalidDataException("配置文件过大，未覆盖。");
            var c=JsonSerializer.Deserialize<Configuration>(f,Options)??throw new InvalidDataException("配置为空。");c.Validate();return c;
        }
        catch(FileNotFoundException){var c=Configuration.Default();Save(c);return c;}
        catch(DirectoryNotFoundException){var c=Configuration.Default();Save(c);return c;}
    }
    public void Save(Configuration c)
    {
        c.Validate();Directory.CreateDirectory(Path.GetDirectoryName(PathName)!);var tmp=PathName+"."+Guid.NewGuid().ToString("N")+".tmp";
        try{using(var f=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){JsonSerializer.Serialize(f,c,Options);f.Flush(true);}if(File.Exists(PathName))File.Replace(tmp,PathName,PathName+".bak");else File.Move(tmp,PathName,false);}
        finally{if(File.Exists(tmp))File.Delete(tmp);}
    }
}

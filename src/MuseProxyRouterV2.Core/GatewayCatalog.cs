using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using MuseProxyRouterV2.Core.Capture;

namespace MuseProxyRouterV2.Core;

public sealed record GatewayEntry(int Id,string Name,string Address,int Port,string CredentialPath,bool LegacyCredential=false)
{
    public GatewayLine Line => (GatewayLine)Id;
    public void Validate()
    {
        if(Id<1 || Id>1000000 || string.IsNullOrWhiteSpace(Name) || Name.Length>80 || Name.Any(char.IsControl) ||
           !IPAddress.TryParse(Address,out var ip) || ip.AddressFamily!=AddressFamily.InterNetwork ||
           ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast) || ip.GetAddressBytes()[0]>=224 || Port is <1 or >65535 ||
           !Path.IsPathFullyQualified(CredentialPath) || (LegacyCredential && Id is not (1 or 2)))
            throw new InvalidDataException("线路需要名称、有效 IPv4、1–65535 端口及独立凭据引用。");
    }
}
public sealed class GatewayCatalog
{
    public int Version {get;set;}=1;
    public int NextId {get;set;}=3;
    public List<GatewayEntry> Gateways {get;set;}=[];
    public void Validate()
    {
        if(Version!=1 || Gateways is null || Gateways.Count>128 || NextId<3 || NextId>1000000)
            throw new InvalidDataException("线路配置版本或数量无效。");
        foreach(var g in Gateways)g.Validate();
        if(Gateways.Select(g=>g.Id).Distinct().Count()!=Gateways.Count || Gateways.Any(g=>g.Id>=NextId) ||
           Gateways.Select(g=>g.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count()!=Gateways.Count)
            throw new InvalidDataException("线路 ID 或名称重复。");
    }
    public static int ResolveId(GatewayLine line)=>line==GatewayLine.Legacy?1:(int)line;
    public void Remove(int id,IEnumerable<Capture.ProcessRule> rules)
    {
        if(rules.Any(r=>r.Action==RouteAction.PROXY && ResolveId(r.Line)==id))
            throw new InvalidOperationException("仍有程序规则引用此线路（包括禁用规则）；请先重新选线或改为 DIRECT。");
        Gateways.RemoveAll(g=>g.Id==id);
    }
}
public sealed class GatewayCatalogStore(string path)
{
    public GatewayCatalog LoadOrMigrate(XrayRuntimeSettings settings)
    {
        if(File.Exists(path))return Load();
        // Metadata-only migration. Original credentials are neither copied nor rewritten.
        var c=new GatewayCatalog();
        if(!string.IsNullOrWhiteSpace(settings.SecretsPath))c.Gateways.Add(new(1,"Gateway A",Gateway01.Address,Gateway01.Port,settings.SecretsPath,true));
        if(!string.IsNullOrWhiteSpace(settings.GatewayBSecretsPath))c.Gateways.Add(new(2,"Gateway B",DualLineRouting.Address(GatewayLine.B),Gateway01.Port,settings.GatewayBSecretsPath,true));
        Save(c);return c;
    }
    public GatewayCatalog Load(){var c=JsonSerializer.Deserialize<GatewayCatalog>(File.ReadAllBytes(path))??throw new InvalidDataException("线路列表为空。");c.Validate();return c;}
    public void Save(GatewayCatalog c)
    {
        c.Validate();Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        try{using(var s=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){JsonSerializer.Serialize(s,c,new JsonSerializerOptions{WriteIndented=true});s.Flush(true);}
            if(File.Exists(path))File.Replace(temp,path,path+".bak");else File.Move(temp,path);}
        finally{if(File.Exists(temp))File.Delete(temp);}
    }
}
public static class ConfiguredGatewaySecrets
{
    private sealed record Payload(int Version,int Id,string Address,int Port,GatewayCredential Credential);
    public static GatewayCredential Load(GatewayEntry entry)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        entry.Validate();
        if(entry.LegacyCredential){if(entry.Address!=DualLineRouting.Address(entry.Line)||entry.Port!=Gateway01.Port)throw new InvalidDataException("旧凭据地址绑定不一致。");return GatewaySecrets.Load(entry.CredentialPath,entry.Line);}
        byte[]? plain=null;
        try{plain=ProtectedData.Unprotect(File.ReadAllBytes(entry.CredentialPath),null,DataProtectionScope.CurrentUser);
            var p=JsonSerializer.Deserialize<Payload>(plain);
            if(p is null||p.Version!=1||p.Id!=entry.Id||p.Address!=entry.Address||p.Port!=entry.Port||string.IsNullOrEmpty(p.Credential?.User)||string.IsNullOrEmpty(p.Credential.Password))throw new InvalidDataException("线路凭据绑定无效。");
            return p.Credential;}
        finally{if(plain is not null)CryptographicOperations.ZeroMemory(plain);}
    }
    public static GatewayEntry SaveNew(int id,string name,string address,int port,GatewayCredential secret,string vault)
    {
        if(string.IsNullOrWhiteSpace(secret.User)||string.IsNullOrEmpty(secret.Password))throw new InvalidDataException("用户名与密码不能为空。");
        var file=Path.Combine(Path.GetFullPath(vault),Guid.NewGuid().ToString("N")+".dpapi");
        var entry=new GatewayEntry(id,name.Trim(),address.Trim(),port,file);entry.Validate();
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        if(Directory.Exists(vault) && (File.GetAttributes(vault)&FileAttributes.ReparsePoint)!=0)throw new IOException("凭据目录不能是链接。");
        Directory.CreateDirectory(vault);
        var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{WindowsIdentity.GetCurrent().User!,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null)})
            acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        new DirectoryInfo(vault).SetAccessControl(acl);
        var plain=JsonSerializer.SerializeToUtf8Bytes(new Payload(1,id,entry.Address,port,secret));
        try{var encrypted=ProtectedData.Protect(plain,null,DataProtectionScope.CurrentUser);using var s=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None);s.Write(encrypted);s.Flush(true);}
        finally{CryptographicOperations.ZeroMemory(plain);}
        return entry;
    }
}
public sealed record GatewayRuntimeLine(GatewayEntry Entry,int LocalPort,GatewayCredential? Credential,string? Unavailable);
public sealed class GatewayRuntimePlan
{
    public IReadOnlyList<GatewayRuntimeLine> Lines {get;}
    public int LegacyPort {get;}
    private GatewayRuntimePlan(List<GatewayRuntimeLine> lines,int legacyPort){Lines=lines;LegacyPort=legacyPort;}
    public int[] Ports=>Lines.Select(l=>l.LocalPort).Prepend(LegacyPort).ToArray();
    public static GatewayRuntimePlan Create(GatewayCatalog catalog,RouterConfig config,int legacyPort=DualLineRouting.DesktopLegacyPort,Func<int>? allocate=null)
    {
        catalog.Validate();
        foreach(var r in config.Rules.Where(r=>r.Action==RouteAction.PROXY))
            if(!catalog.Gateways.Any(g=>g.Id==GatewayCatalog.ResolveId(r.Line)))throw new InvalidDataException("程序引用的线路不存在；请重新选线，未回退 DIRECT。");
        var lines=new List<GatewayRuntimeLine>();var used=new HashSet<int>{legacyPort};
        foreach(var g in catalog.Gateways){int port;int attempts=0;
            do{if(++attempts>128)throw new IOException("无法分配独立本地端口。");if(allocate is not null)port=allocate();else{var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();port=((IPEndPoint)listener.LocalEndpoint).Port;listener.Stop();}if(port is <1 or >65535)throw new IOException("无效本地端口。");}while(!used.Add(port));
            GatewayCredential? credential=null;string? failure=null;
            try{credential=ConfiguredGatewaySecrets.Load(g);}catch(Exception e) when(e is IOException or UnauthorizedAccessException or CryptographicException or JsonException){failure=e.GetType().Name;}
            lines.Add(new(g,port,credential,failure));}
        return new(lines,legacyPort);
    }
    public Dictionary<GatewayLine,int> Endpoints()=>Lines.ToDictionary(l=>l.Entry.Line,l=>l.LocalPort);
    public string Generate()
    {
        var inbounds=Lines.Select(l=>(object)new{tag="line-"+l.Entry.Id,listen="127.0.0.1",port=l.LocalPort,protocol="http",settings=new{}}).ToList();
        inbounds.Add(new{tag="legacy",listen="127.0.0.1",port=LegacyPort,protocol="http",settings=new{}});
        var outbounds=new List<object>{new{tag="reject",protocol="blackhole",settings=new{}}};
        outbounds.AddRange(Lines.Where(l=>l.Credential is not null).Select(l=>(object)new{tag="gateway-"+l.Entry.Id,protocol="socks",settings=new{address=l.Entry.Address,port=l.Entry.Port,user=l.Credential!.User,pass=l.Credential.Password}}));
        var rules=Lines.Select(l=>(object)new{type="field",inboundTag=new[]{"line-"+l.Entry.Id},outboundTag=l.Credential is null?"reject":"gateway-"+l.Entry.Id}).ToList();
        rules.Add(new{type="field",inboundTag=new[]{"legacy"},outboundTag=Lines.Any(l=>l.Entry.Id==1&&l.Credential is not null)?"gateway-1":"reject"});
        return JsonSerializer.Serialize(new{log=new{loglevel="none"},inbounds,outbounds,routing=new{rules}});
    }
}

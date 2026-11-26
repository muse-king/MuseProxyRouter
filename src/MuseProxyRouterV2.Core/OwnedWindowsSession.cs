using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
namespace MuseProxyRouterV2.Core;

public sealed record WindowsObservation(NetworkResource[] Resources,WindowsResourceClaim[] Claims);
public sealed record OwnedProcessClaim(int Pid,long StartUtcTicks,string ExePath,string Sha256,int ParentPid);
public sealed record OwnedRecoveryRequest(string RunId,int TimeoutSeconds,bool OwnerAuthorized,
    WindowsObservation Baseline,WindowsObservation? Observed,bool CreationPending,OwnedProcessClaim[] Processes,bool ProcessOnly=false);
public interface IWindowsSessionObserver { WindowsObservation Capture(string runId); }

/// <summary>Atomic, durable creation-side checkpoint. No network commands are issued here.</summary>
public sealed class OwnedWindowsSession(string path,IWindowsSessionObserver observer)
{
    public string RequestPath=>Path.GetFullPath(path);
    public static void Save(string path,OwnedRecoveryRequest request)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        string temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        try {using(var f=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {f.Write(JsonSerializer.SerializeToUtf8Bytes(request));f.Flush(true);}File.Move(temp,path,true);}
        finally{if(File.Exists(temp))File.Delete(temp);}
    }
    public static OwnedRecoveryRequest Load(string path)=>JsonSerializer.Deserialize<OwnedRecoveryRequest>(File.ReadAllBytes(path))??throw new InvalidDataException();
    public void Prepare(string runId,int timeout,bool authorized)
    {
        if(File.Exists(path)||!Guid.TryParseExact(runId,"N",out _)||timeout is <1 or >60)throw new InvalidDataException("恢复实例不能复用。");
        var baseline=observer.Capture(runId);
        if(baseline.Claims.Any(c=>c.InterfaceName=="MuseV2-"+runId))throw new InvalidDataException("本次适配器已存在，不能声明新建归属。");
        Save(path,new(runId,timeout,authorized,baseline,null,true,[]));
    }
    public void RecordProcess(OwnedProcessClaim process)
    {
        var request=Load(path);if(request.Processes.Any(p=>p.Pid==process.Pid))throw new InvalidDataException();
        Save(path,request with{Processes=request.Processes.Append(process).ToArray()});
    }
    public void ObserveCreated()
    {
        var request=Load(path);var actual=observer.Capture(request.RunId);
        // Refuse foreign changes before committing a complete ownership claim.
        OwnedRecoveryEngine.Plan(request with{Observed=actual,CreationPending=false},actual);
        Save(path,request with{Observed=actual,CreationPending=false});
    }
}

public static class OwnedRecoveryEngine
{
    public static RecoveryManifest Plan(OwnedRecoveryRequest request,WindowsObservation actual)
    {
        if(!Guid.TryParseExact(request.RunId,"N",out _)||request.TimeoutSeconds is <1 or >60)throw new InvalidDataException("无效恢复实例。");
        if(request.ProcessOnly)
        {
            var originalNetwork=request.Baseline.Resources.ToDictionary(r=>r.Key);
            var observedNetwork=actual.Resources.ToDictionary(r=>r.Key);
            if(!originalNetwork.Keys.ToHashSet().SetEquals(observedNetwork.Keys)||originalNetwork.Any(p=>!NetworkRollback.Same(p.Value,observedNetwork[p.Key]))||
                !request.Baseline.Claims.OrderBy(c=>c.Key).SequenceEqual(actual.Claims.OrderBy(c=>c.Key)))
                throw new InvalidDataException("仅进程恢复检测到外部网络漂移；禁止撤销任何网络资源。");
            return new(request.RunId,request.TimeoutSeconds,[],[]);
        }
        string name="MuseV2-"+request.RunId;
        var owned=actual.Claims.Where(c=>c.InterfaceName==name).GroupBy(c=>c.InterfaceGuid).ToArray();
        if(owned.Length>1)throw new InvalidDataException("适配器归属不唯一。");
        var guid=owned.Length==1?owned[0].Key:Guid.Empty;
        var claims=actual.Claims.ToDictionary(c=>c.Key);
        var baseline=request.Baseline.Resources.ToDictionary(r=>r.Key);
        var current=actual.Resources.ToDictionary(r=>r.Key);
        foreach(var prior in request.Baseline.Claims)
            if(!claims.TryGetValue(prior.Key,out var now)||prior!=now)
                throw new InvalidDataException("已有资源的身份发生变化："+prior.Key);
        var changes=new List<NetworkChange>();
        foreach(string key in baseline.Keys.Union(current.Keys))
        {
            var before=baseline.GetValueOrDefault(key);var after=current.GetValueOrDefault(key);
            if(NetworkRollback.Same(before,after))continue;
            if(after is null||!claims.TryGetValue(key,out var c)||c.InterfaceGuid!=guid||guid==Guid.Empty||
               c.InterfaceName!=name||c.RunId!=request.RunId||c.InterfaceIndex<=0||!c.PnpInstanceId.StartsWith("SWD\\",StringComparison.OrdinalIgnoreCase)||
               request.Baseline.Claims.Any(b=>b.InterfaceGuid==guid||b.InterfaceIndex==c.InterfaceIndex))
                throw new InvalidDataException("网络资源身份不明或已有接口被修改："+key);
            if(before is not null)throw new InvalidDataException("禁止覆盖已有网络资源："+key);
            if(after.Kind=="Dns")continue; // Newly created interface DNS disappears with its owned adapter; never reset existing DNS.
            if(after.Kind is not ("Tun" or "Route"))throw new InvalidDataException();
            changes.Add(new(null,after,true));
        }
        // Persisted observed state is authoritative. Do not reinterpret a third-party edit as ours.
        if(request.Observed is not null)
        {
            var observed=request.Observed.Resources.ToDictionary(r=>r.Key);
            foreach(var change in changes)
                if(!NetworkRollback.Same(observed.GetValueOrDefault(change.After.Key),change.After)||
                   request.Observed.Claims.SingleOrDefault(c=>c.Key==change.After.Key)!=claims[change.After.Key])
                    throw new InvalidDataException("记录后资源发生变化："+change.After.Key);
        }
        // Reverse rollback removes routes before removing their interface.
        return new(request.RunId,request.TimeoutSeconds,[],changes.OrderBy(c=>c.After.Kind=="Tun"?0:1).ToArray());
    }
    public static RollbackResult Execute(OwnedRecoveryRequest request,IWindowsSessionObserver observer,IWindowsRecoveryCommands commands,bool authorized,Action<string,string>? checkpoint=null)
    {
        if(!authorized||!request.OwnerAuthorized)return new("BLOCKED",[],["NETWORK_RECOVERY_NOT_AUTHORIZED"]);
        try
        {
            var actual=observer.Capture(request.RunId);var manifest=Plan(request,actual);
            var store=new WindowsResourceStore(request.RunId,actual.Claims.ToDictionary(c=>c.Key),commands,true);
            var result=NetworkRollback.Execute(manifest,store,checkpoint);
            if(result.Status!="PASS")return result with{Status="BLOCKED"};
            if(NetworkRollback.Diff(request.Baseline.Resources,observer.Capture(request.RunId).Resources).Length!=0)
                return new("BLOCKED",result.Completed,["BASELINE_POSTCONDITION_FAILED"]);
            return result;
        }
        catch(Exception e){return new("BLOCKED",[],[e.GetType().Name+"/0x"+e.HResult.ToString("X8")]);}
    }
    public static bool IsAdministrator()=>OperatingSystem.IsWindows()&&new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    public static void StopOwnedProcess(OwnedProcessClaim claim)
    {
        if(claim.Pid<=0||claim.ParentPid<=0||claim.StartUtcTicks<=0||!Path.IsPathFullyQualified(claim.ExePath)||
           Path.GetFileName(claim.ExePath).ToLowerInvariant() is not ("xray.exe" or "sing-box.exe"))throw new InvalidDataException("组件归属不完整。");
        Process p;try{p=Process.GetProcessById(claim.Pid);}catch(ArgumentException){return;}
        using(p)
        {
            if(p.HasExited)return;
            if(p.StartTime.ToUniversalTime().Ticks!=claim.StartUtcTicks||!string.Equals(p.MainModule!.FileName,claim.ExePath,StringComparison.OrdinalIgnoreCase)||
               Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(claim.ExePath)))!=claim.Sha256||
               WindowsRecoveryCommands.QueryParent(claim.Pid)!=claim.ParentPid)throw new InvalidDataException("组件身份已改变，未结束进程。");
            p.Kill();if(!p.WaitForExit(5000))throw new TimeoutException("自有进程未退出。");
        }
    }
}

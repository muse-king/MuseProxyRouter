using System.Security.Cryptography;
using System.Text.Json;
namespace MuseProxyRouterV2.Core;

public sealed record Phase1BPlan(ComponentIdentity SingBox,ComponentIdentity Recovery,XrayRuntimeSettings Xray,string WorkDirectory,int HoldSeconds=5,int TimeoutSeconds=60)
{
    public void Validate()
    {
        if(HoldSeconds is <1 or >10||TimeoutSeconds!=60||!Path.IsPathFullyQualified(WorkDirectory))throw new InvalidDataException("首次测试仅1至10秒，独立保护固定60秒。");
        foreach(var component in new[]{SingBox,Recovery,new ComponentIdentity(Xray.ExePath,Xray.Sha256)})
            if(!Path.IsPathFullyQualified(component.ExePath)||component.Sha256.Length!=64||!component.ExePath.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("组件路径/身份缺失。");
        if(!Path.IsPathFullyQualified(Xray.SecretsPath))throw new InvalidDataException("凭据须为当前用户加密文件绝对路径。");
    }
    public static Phase1BPlan Load(string path)
    {var p=JsonSerializer.Deserialize<Phase1BPlan>(File.ReadAllBytes(path),new JsonSerializerOptions{UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow})??throw new InvalidDataException();p.Validate();return p;}
    public static Configuration TestConfiguration()=>new(){Enabled=true,ProcessRules=[],RunAtLogin=false};
}
public sealed record Phase1BQualification(bool Administrator,bool ExecutablesAllowed,bool RecoveryReadable,bool SignedDriverInstalled,bool PortFree,string[] Details);
public sealed record Phase1BResult(string Status,string Mode,string? RunId,bool Started,RollbackResult? Recovery,string[] Errors,bool NetworkMutationRequested);
public interface IPhase1BLifecycle:IAsyncDisposable
{
    bool Armed{get;}bool Healthy{get;}
    Task<bool> Begin(SafetyInputs permission,RecoveryManifest manifest,CancellationToken token);
    Task<RollbackResult> Finish();
}
public static class Phase1BEntry
{
    public static string[] Blockers(Phase1BQualification q,bool networkAuthorized,bool driverInitializationAuthorized)
    {
        var e=new List<string>();
        if(!networkAuthorized)e.Add("OWNER_NETWORK_AUTH_REQUIRED");
        if(!q.Administrator)e.Add("ADMIN_TOKEN_REQUIRED_NO_AUTO_ELEVATION");
        if(!q.ExecutablesAllowed)e.Add("COMPONENT_EXECUTION_NOT_QUALIFIED");
        if(!q.RecoveryReadable)e.Add("RECOVERY_READONLY_NOT_QUALIFIED");
        if(!q.SignedDriverInstalled)e.Add("SIGNED_INSTALLED_WINTUN_NOT_CONFIRMED");
        // CreateAdapter executes DriverInstall even when a package is already present. This is a separate consent, never inferred from TUN consent.
        if(!driverInitializationAuthorized)e.Add("DRIVER_INITIALIZATION_REQUIRES_SEPARATE_OWNER_AUTH");
        if(!q.PortFree)e.Add("DEDICATED_20808_IN_USE");
        return e.ToArray();
    }
    public static async Task<Phase1BResult> Execute(Phase1BPlan plan,Phase1BQualification q,bool networkAuthorized,bool driverInitializationAuthorized,
        Func<string,IPhase1BLifecycle> factory,Func<int,Task>? delay=null,CancellationToken token=default)
    {
        plan.Validate();var blockers=Blockers(q,networkAuthorized,driverInitializationAuthorized);
        if(blockers.Length!=0)return new("BLOCKED","LIVE_GATE_NOT_STARTED",null,false,null,blockers,false);
        string run=Guid.NewGuid().ToString("N");string directory=Path.Combine(plan.WorkDirectory,run);
        Directory.CreateDirectory(directory);
        string stop=Path.Combine(directory,"stop.request");
        File.WriteAllText(Path.Combine(directory,"entry.json"),JsonSerializer.Serialize(new{RunId=run,StopFile=stop,DeadlineSeconds=60,
            WatchRequest=Path.Combine(directory,"guard","request-"+run+".json"),Receipt=Path.Combine(directory,"guard","receipt-"+run+".json"),ProcessRules=Array.Empty<string>()}));
        var errors=new List<string>();bool began=false;RollbackResult? result=null;
        await using var life=factory(directory);
        try
        {
            began=await life.Begin(new(false,true,true,true,true,true),new(run,60,[],[]),token);
            if(!began)errors.Add("PROTECTED_LIFECYCLE_REFUSED");
            if(began)
                for(int tick=0;tick<plan.HoldSeconds*10;tick++)
                {
                    token.ThrowIfCancellationRequested();
                    if(File.Exists(stop))break;
                    if(!life.Healthy)throw new IOException("OWNED_COMPONENT_OR_WATCHDOG_EXITED");
                    await (delay??(ms=>Task.Delay(ms,token)))(100);
                }
        }
        catch(Exception e){errors.Add(e.GetType().Name+"/0x"+e.HResult.ToString("X8"));}
        finally
        {
            // Caller cancellation never cancels independent rollback or normal teardown.
            if(life.Armed)try{result=await life.Finish();}catch(Exception e){errors.Add("RECOVERY_FAILED:"+e.GetType().Name);}
        }
        if(result?.Status!="PASS")errors.Add("RESTORE_NOT_VERIFIED");
        return new(errors.Count==0?"PASS":"BLOCKED","REAL_TUN_LIFECYCLE_ONLY",run,began,result,errors.ToArray(),true);
    }
    public static void RequestStop(string directory)
    {
        string full=Path.GetFullPath(directory);using var d=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(full,"entry.json")));
        string run=d.RootElement.GetProperty("RunId").GetString()!;
        if(!Guid.TryParseExact(run,"N",out _)||Path.GetFileName(full)!=run||d.RootElement.GetProperty("StopFile").GetString()!=Path.Combine(full,"stop.request"))throw new InvalidDataException("停止标记归属不符。");
        File.WriteAllText(Path.Combine(full,"stop.request"),"OWNER_STOP");
    }
}

public sealed class NativePhase1BLifecycle: IPhase1BLifecycle
{
    private readonly XrayManager xray;private readonly PreparedRoutingLifecycle lifecycle;
    public NativePhase1BLifecycle(Phase1BPlan p,string directory)
    {
        xray=new(new(p.Xray.ExePath,p.Xray.Sha256),p.Xray.SecretsPath);
        // Actual call site into the existing protected V2 path; no parallel router or raw sing-box start.
        lifecycle=V2SafetyFactory.Create(xray,p.SingBox,p.Recovery,Phase1BPlan.TestConfiguration(),new(true,true,true,true),directory,liveRecoveryAuthorized:true);
    }
    public bool Armed=>lifecycle.RecoveryArmed;
    public bool Healthy=>lifecycle.Healthy;
    public Task<bool> Begin(SafetyInputs p,RecoveryManifest m,CancellationToken t)=>lifecycle.Begin(p,m,[],t);
    public Task<RollbackResult> Finish()=>lifecycle.Finish();
    public async ValueTask DisposeAsync()=>await xray.DisposeAsync();
}

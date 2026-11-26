using System.Text.Json;
namespace MuseProxyRouterV2.Core;
public sealed record SafetyInputs(bool Simulation,bool OwnerNetworkAuthorized=false,bool AdministratorVerified=false,
    bool ExecutionQualified=false,bool RecoveryPrivilegeVerified=false,bool BackendQualified=false);
public sealed record GuardProof(string RunId,string Mode,bool Ready,bool IdentityVerified,bool RecoveryPrivilegeVerified,
    int WorkerPid=0,long WorkerStartUtcTicks=0,DateTimeOffset? Deadline=null,string? OwnedRequestPath=null);
public interface IIndependentRecoveryGuard
{
    bool IsAlive=>true;
    Task<GuardProof> Arm(string runId,RecoveryManifest manifest,NetworkResource[] current,CancellationToken token);
    Task<RollbackResult> WaitForRecovery(CancellationToken token);
    Task RemoveOwnTask();
}
public interface ISafetySession
{bool IsSimulation{get;}bool IsHealthy=>true;void RecoveryReady(GuardProof proof,SafetyInputs inputs){}Task Start(CancellationToken token);Task Stop(CancellationToken token);}
public sealed class PreparedRoutingLifecycle(ISafetySession session,IIndependentRecoveryGuard guard,string journalDirectory)
{
    private readonly SemaphoreSlim gate=new(1,1);private bool prepared,started,startAttempted;
    public string Status{get;private set;}="Stopped";
    public bool RecoveryArmed=>prepared;
    public bool Healthy=>started&&session.IsHealthy&&guard.IsAlive;
    public async Task<bool> Begin(SafetyInputs inputs,RecoveryManifest manifest,NetworkResource[] current,CancellationToken token=default)
    {
        await gate.WaitAsync(token);
        try
        {
            if(prepared||started)throw new InvalidOperationException("恢复任务已登记，必须先完成并清理。");
            if(inputs.Simulation!=session.IsSimulation||!inputs.ExecutionQualified||
                !inputs.Simulation&&(!inputs.OwnerNetworkAuthorized||!inputs.AdministratorVerified||!inputs.RecoveryPrivilegeVerified||!inputs.BackendQualified))
            {Status="Blocked";return false;}
            var journal=new RecoveryJournal(journalDirectory);journal.SaveManifest(manifest);journal.Checkpoint("session","BeforeGuard");
            GuardProof proof;
            try{proof=await guard.Arm(manifest.RunId,manifest,current,token);prepared=true;}
            catch{Status="Blocked";await guard.RemoveOwnTask();throw;}
            if(!proof.Ready||!proof.IdentityVerified||proof.RunId!=manifest.RunId||
                proof.Mode!=(inputs.Simulation?"SIMULATION_ONLY":"AUTHORIZED_LIVE")||!inputs.Simulation&&!proof.RecoveryPrivilegeVerified)
            {Status="Blocked";await guard.RemoveOwnTask();prepared=false;return false;}
            journal.Checkpoint("session","RecoveryArmed");
            try{session.RecoveryReady(proof,inputs);startAttempted=true;await session.Start(token);started=true;Status=inputs.Simulation?"SimulationActive":"ActiveUnverified";return true;}
            catch{Status="RecoveryRequired";throw;} // keep independent recovery armed, not orphaned/disarmed
        }
        finally{gate.Release();}
    }
    public async Task<RollbackResult> Finish(CancellationToken token=default)
    {
        await gate.WaitAsync(token);
        try
        {
            if(!prepared)return new("BLOCKED",[],["RECOVERY_NOT_ARMED"]);
            // Fault handling cannot bypass independently observed rollback result.
            if(startAttempted){try{await session.Stop(token);started=false;startAttempted=false;}catch{Status="RecoveryRequired";throw;}}
            var result=await guard.WaitForRecovery(token);
            if(result.Status!="PASS"){Status="RecoveryRequired";return result;}
            await guard.RemoveOwnTask();prepared=false;Status="Recovered";return result;
        }
        finally{gate.Release();}
    }
}
public sealed class OwnedResourceLedger(string runId,string path)
{
    private readonly Dictionary<string,NetworkResource?> before=new();
    private readonly Dictionary<string,NetworkChange> changes=new();
    private readonly object sync=new();
    private void Append(object record)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        using var file=new FileStream(path,FileMode.Append,FileAccess.Write,FileShare.Read);
        var bytes=System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(record)+Environment.NewLine);file.Write(bytes);file.Flush(true);
    }
    public void Before(string kind,string id,NetworkResource? baseline)
    {
        lock(sync){string key=kind+":"+id;if(before.ContainsKey(key)||baseline is not null&&baseline.Key!=key)throw new InvalidDataException("基线身份冲突。");Append(new{RunId=runId,Phase="Intent",Key=key,Baseline=baseline});before.Add(key,baseline);}
    }
    public void After(NetworkResource actual,WindowsResourceClaim claim)
    {
        lock(sync)
        {
            if(!before.ContainsKey(actual.Key)||changes.ContainsKey(actual.Key)||claim.RunId!=runId||claim.Key!=actual.Key||claim.InterfaceGuid==Guid.Empty||claim.InterfaceIndex<=0)
                throw new InvalidDataException("实际资源身份未确认。");
            if(actual.Kind=="Tun"&&(before[actual.Key] is not null||claim.InterfaceName!="MuseV2-"+runId))throw new InvalidDataException("不是本实例新TUN。");
            var change=new NetworkChange(before[actual.Key],actual,true);Append(new{RunId=runId,Phase="Observed",Change=change,Claim=claim});changes.Add(actual.Key,change);
        }
    }
    public RecoveryManifest Manifest(int timeout=60)
    {
        lock(sync){if(before.Count!=changes.Count)throw new InvalidDataException("存在尚未识别的变更，禁止假报完整清单。");return new(runId,timeout,before.Values.Where(x=>x is not null).Select(x=>x!).ToArray(),changes.Values.ToArray());}
    }
    public void RecordArtifact(string kind,string absoluteIdentity,string digest)
    {
        lock(sync){if(kind is not ("Process" or "Config" or "Task")||string.IsNullOrWhiteSpace(absoluteIdentity)||string.IsNullOrWhiteSpace(digest))throw new InvalidDataException("附属资源身份缺失。");Append(new{RunId=runId,Phase="OwnedArtifact",Kind=kind,Identity=absoluteIdentity,Digest=digest});}
    }
}

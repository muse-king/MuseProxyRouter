using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
namespace MuseProxyRouterV2.Core;
/// <summary>Independent task, default simulation. Live mode requires explicit owner authorization and an already elevated token.</summary>
public sealed class ScheduledRecoveryGuard(ComponentIdentity recovery,string directory,bool liveAuthorized=false,bool processOnly=false):IIndependentRecoveryGuard
{
    private string? taskName,receipt;private dynamic? folder;private bool registered;
    public string? TaskName=>taskName;
    public string? ReceiptPath=>receipt;
    private int workerPid;private long workerStarted;
    public bool IsAlive
    {get{try{using var p=Process.GetProcessById(workerPid);return !p.HasExited&&p.StartTime.ToUniversalTime().Ticks==workerStarted;}catch{return false;}}}
    public async Task<GuardProof> Arm(string runId,RecoveryManifest manifest,NetworkResource[] current,CancellationToken token)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        if(liveAuthorized&&!OwnedRecoveryEngine.IsAdministrator())throw new UnauthorizedAccessException("真实独立恢复需要现有管理员令牌，不自动提升权限。");
        using(var f=File.OpenRead(recovery.ExePath))if(Convert.ToHexString(SHA256.HashData(f))!=recovery.Sha256)throw new InvalidDataException("恢复程序身份漂移。");
        Directory.CreateDirectory(directory);receipt=Path.Combine(directory,"receipt-"+runId+".json");var request=Path.Combine(directory,"request-"+runId+".json");
        if(File.Exists(receipt+".ready.json")||File.Exists(request))throw new IOException("拒绝复用旧任务收据。");
        taskName=(liveAuthorized?"MuseV2-GuardLive-":"MuseV2-GuardSimulation-")+runId;
        using var manager=Process.GetCurrentProcess();
        string? ownedRequest=null;
        if(liveAuthorized)
        {
            ownedRequest=Path.Combine(directory,"owned-"+runId+".json");
            new OwnedWindowsSession(ownedRequest,new WindowsSessionObserver()).Prepare(runId,manifest.TimeoutSeconds,true);
            if(processOnly){var saved=OwnedWindowsSession.Load(ownedRequest);OwnedWindowsSession.Save(ownedRequest,saved with{ProcessOnly=true,CreationPending=false,Observed=saved.Baseline});}
            File.WriteAllText(request,JsonSerializer.Serialize(new OwnedWatchRequest(ownedRequest,manager.Id,manager.StartTime.ToUniversalTime().Ticks,taskName)));
        }
        else File.WriteAllText(request,JsonSerializer.Serialize(new{Manifest=manifest,Current=current,TaskName=taskName,FailUndoKey=(string?)null,Watched=new{Pid=manager.Id,StartUtcTicks=manager.StartTime.ToUniversalTime().Ticks}}));
        var ownership=new OwnedResourceLedger(runId,Path.Combine(directory,"owned-artifacts-"+runId+".jsonl"));
        ownership.RecordArtifact("Config",request,Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(request))));
        dynamic service=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;service.Connect();folder=service.GetFolder("\\");dynamic definition=service.NewTask(0);
        definition.Principal.UserId=System.Security.Principal.WindowsIdentity.GetCurrent().Name;definition.Principal.LogonType=3;definition.Principal.RunLevel=liveAuthorized?1:0;
        definition.Settings.Enabled=true;definition.Settings.ExecutionTimeLimit=liveAuthorized?"PT0S":"PT90S";definition.Settings.DisallowStartIfOnBatteries=false;definition.Settings.StopIfGoingOnBatteries=false;
        dynamic action=definition.Actions.Create(0);action.Path=recovery.ExePath;action.WorkingDirectory=Path.GetDirectoryName(recovery.ExePath);
        action.Arguments=(liveAuthorized?"--watch-owned ":"--simulate ")+"\""+request+"\" \""+receipt+"\""+(liveAuthorized?" --network-authorized":"");
        try
        {
            dynamic task=folder.RegisterTaskDefinition(taskName,definition,2,definition.Principal.UserId,null,3,null);registered=true;task.Run(null);
            ownership.RecordArtifact("Task",taskName,recovery.Sha256);
            var deadline=DateTime.UtcNow.AddSeconds(8);
            while(!File.Exists(receipt+".ready.json")){token.ThrowIfCancellationRequested();if(DateTime.UtcNow>deadline)throw new TimeoutException("独立恢复没有就绪收据。");await Task.Delay(100,token);}
            using var ready=JsonDocument.Parse(File.ReadAllBytes(receipt+".ready.json"));int pid=ready.RootElement.GetProperty("Pid").GetInt32();
            using var p=Process.GetProcessById(pid);bool identified=!p.HasExited&&p.StartTime.ToUniversalTime().Ticks==ready.RootElement.GetProperty("StartUtcTicks").GetInt64()&&string.Equals(p.MainModule!.FileName,recovery.ExePath,StringComparison.OrdinalIgnoreCase);
            if(identified)ownership.RecordArtifact("Process",pid+"|"+p.StartTime.ToUniversalTime().Ticks+"|"+recovery.ExePath,recovery.Sha256);
            long started=ready.RootElement.GetProperty("StartUtcTicks").GetInt64();int seconds=ready.RootElement.GetProperty("DeadlineSeconds").GetInt32();
            workerPid=pid;workerStarted=started;
            bool privileged=liveAuthorized&&ready.RootElement.GetProperty("Administrator").GetBoolean()&&
                (processOnly?ready.RootElement.GetProperty("ProcessOnly").GetBoolean():ready.RootElement.GetProperty("NetworkWriteCapability").GetBoolean());
            return new(ready.RootElement.GetProperty("RunId").GetString()!,ready.RootElement.GetProperty("Mode").GetString()!,true,identified,privileged,pid,started,new DateTimeOffset(new DateTime(started,DateTimeKind.Utc)).AddSeconds(seconds),ownedRequest);
        }
        catch{await RemoveOwnTask();throw;}
    }
    public async Task<RollbackResult> WaitForRecovery(CancellationToken token)
    {
        if(receipt is null)throw new InvalidOperationException();var deadline=DateTime.UtcNow.AddSeconds(70);
        while(!File.Exists(receipt)){token.ThrowIfCancellationRequested();if(DateTime.UtcNow>deadline)throw new TimeoutException("独立恢复结果缺失，禁止假报成功。");await Task.Delay(100,token);}
        using var doc=JsonDocument.Parse(File.ReadAllBytes(receipt));if(!doc.RootElement.TryGetProperty("Result",out var result))return new("BLOCKED",[],["RECOVERY_WORKER_FAILED"]);
        return result.Deserialize<RollbackResult>()??throw new InvalidDataException();
    }
    public Task RemoveOwnTask()
    {
        if(registered&&taskName is not null&&folder is not null)
        {try{folder.GetTask(taskName).Stop(0);folder.DeleteTask(taskName,0);}catch(System.Runtime.InteropServices.COMException error)when(error.HResult==unchecked((int)0x80070002)){}registered=false;}taskName=null;
        return Task.CompletedTask;
    }
}

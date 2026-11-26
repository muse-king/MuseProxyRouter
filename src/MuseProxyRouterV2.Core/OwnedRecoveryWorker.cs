using System.Diagnostics;
using System.Text.Json;
namespace MuseProxyRouterV2.Core;

public sealed record OwnedWatchRequest(string OwnedRequestPath,int ManagerPid,long ManagerStartUtcTicks,string? TaskName=null);
public static class OwnedRecoveryWorker
{
    public static async Task<int> Run(string watchPath,string receipt,bool wait)
    {
        var log=new RecoveryEvidence(receipt+".events.jsonl");
        try
        {
            var watch=JsonSerializer.Deserialize<OwnedWatchRequest>(File.ReadAllBytes(watchPath))??throw new InvalidDataException();
            var request=OwnedWindowsSession.Load(watch.OwnedRequestPath);
            if(!request.OwnerAuthorized||!OwnedRecoveryEngine.IsAdministrator()||request.TimeoutSeconds is <1 or >60)
                throw new UnauthorizedAccessException("真实恢复要求独立授权及实际管理员令牌；不自动提升权限。");
            var observer=new WindowsSessionObserver();
            if(!request.ProcessOnly)OwnedRecoveryEngine.Plan(request,observer.Capture(request.RunId));
            using var self=Process.GetCurrentProcess();
            var deadline=DateTimeOffset.UtcNow.AddSeconds(request.TimeoutSeconds);
            File.WriteAllText(receipt+".ready.json",JsonSerializer.Serialize(new{Pid=self.Id,StartUtcTicks=self.StartTime.ToUniversalTime().Ticks,
                request.RunId,Mode="AUTHORIZED_LIVE",Administrator=true,NetworkWriteCapability=!request.ProcessOnly,ProcessOnly=request.ProcessOnly,DeadlineSeconds=request.TimeoutSeconds}));
            string trigger="ManualRecovery";
            if(wait)
            {
                trigger="Timeout";
                while(DateTimeOffset.UtcNow<deadline)
                {
                    try{using var p=Process.GetProcessById(watch.ManagerPid);if(p.HasExited||p.StartTime.ToUniversalTime().Ticks!=watch.ManagerStartUtcTicks){trigger="ManagerExited";break;}}
                    catch{trigger="ManagerIdentityUnavailable";break;}
                    request=OwnedWindowsSession.Load(watch.OwnedRequestPath);
                    bool exited=false;
                    foreach(var c in request.Processes)
                    {try{using var p=Process.GetProcessById(c.Pid);if(p.HasExited||p.StartTime.ToUniversalTime().Ticks!=c.StartUtcTicks)exited=true;}catch{exited=true;}}
                    if(exited){trigger="OwnedComponentExited";break;}
                    await Task.Delay(100);
                }
            }
            request=OwnedWindowsSession.Load(watch.OwnedRequestPath);
            // Validate ownership/conflicts before stopping even an owned execution component.
            if(!request.ProcessOnly)OwnedRecoveryEngine.Plan(request,observer.Capture(request.RunId));
            foreach(var c in request.Processes.Reverse())OwnedRecoveryEngine.StopOwnedProcess(c);
            var journal=new RecoveryJournal(receipt+".progress");
            var result=OwnedRecoveryEngine.Execute(request,observer,new WindowsRecoveryCommands(true),true,journal.Checkpoint);
            File.WriteAllText(receipt,JsonSerializer.Serialize(new{Mode="AUTHORIZED_LIVE",Trigger=trigger,Result=result,NetworkMutationPermitted=!request.ProcessOnly},new JsonSerializerOptions{WriteIndented=true}));
            if(result.Status=="PASS"&&watch.TaskName is not null)
                RecoveryTaskCleanup.RemoveCompletedOwned(watch.TaskName,request.RunId,watchPath,receipt);
            return result.Status=="PASS"?0:1;
        }
        catch(Exception e)
        {
            log.Record("recovery","OwnedWindows","BLOCKED",e);
            File.WriteAllText(receipt,JsonSerializer.Serialize(new{Mode="AUTHORIZED_LIVE",Result=new RollbackResult("BLOCKED",[],[e.GetType().Name+"/0x"+e.HResult.ToString("X8")])}));return 1;
        }
    }
}

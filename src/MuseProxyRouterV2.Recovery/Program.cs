using System.Diagnostics;
using System.Text.Json;
using MuseProxyRouterV2.Core;

if(args.Length==2&&args[0]=="--watch-capture-test")return await CaptureEmergencyStop.Watch(Path.GetFullPath(args[1]));
if(args.Length==2&&args[0]=="--stop-capture-test")
{var path=Path.GetFullPath(args[1]);var plan=CaptureProcessPlan.Load(path);var result=await CaptureEmergencyStop.Stop(path,"OfflineEmergency");CaptureProcessPlan.Save(plan.PathOf("offline-stop.result.json"),result);return result.Status=="PASS"?0:1;}

if(args.Length==2&&args[0]=="--qualify-readonly")
{
    try
    {
        using var self=Process.GetCurrentProcess();
        var snapshot=new WindowsSessionObserver().Capture(Guid.NewGuid().ToString("N"));
        bool administrator=OwnedRecoveryEngine.IsAdministrator();
        File.WriteAllText(args[1],JsonSerializer.Serialize(new{Mode="READ_ONLY_QUALIFICATION",Pid=self.Id,StartUtcTicks=self.StartTime.ToUniversalTime().Ticks,
            ExePath=Environment.ProcessPath,Administrator=administrator,InventoryReadable=true,ResourceCount=snapshot.Resources.Length,
            LiveBackendImplemented=true,LiveMutationVerified=false,NetworkMutation=false},new JsonSerializerOptions{WriteIndented=true}));return 0;
    }
    catch(Exception e){File.WriteAllText(args[1],JsonSerializer.Serialize(new{Status="BLOCKED",Error=e.GetType().Name,Detail=e.Message,Code=e.HResult,NetworkMutation=false}));return 1;}
}
if(args.Length==4&&args[3]=="--network-authorized"&&args[0] is "--watch-owned" or "--recover-owned")
    return await OwnedRecoveryWorker.Run(Path.GetFullPath(args[1]),Path.GetFullPath(args[2]),args[0]=="--watch-owned");

if(args.Length==3&&args[0]=="--inspect-windows")
{
    var claims=JsonSerializer.Deserialize<WindowsResourceClaim[]>(File.ReadAllBytes(args[1]))??throw new InvalidDataException();
    var backend=new WindowsRecoveryCommands();var rows=claims.Select(c=>new{c.Key,Resource=backend.Read(c,c.Key.Split(':')[0])}).ToArray();
    File.WriteAllText(args[2],JsonSerializer.Serialize(new{Mode="READ_ONLY",Resources=rows,NetworkMutation=false},new JsonSerializerOptions{WriteIndented=true}));return 0;
}
if(args.Length==4&&args[0]=="--diff")
{
    var changes=NetworkRollback.Diff(NetworkSnapshot.ReadWindowsJson(args[1]),NetworkSnapshot.ReadWindowsJson(args[2]));
    File.WriteAllText(args[3],JsonSerializer.Serialize(new{Status=changes.Length==0?"PASS":"PARTIAL",Changes=changes,NetworkMutation=false},new JsonSerializerOptions{WriteIndented=true}));return changes.Length==0?0:1;
}
if(args.Length!=3||args[0]!="--simulate")return 2; // no live switch or elevated mutation path
string manifestPath=Path.GetFullPath(args[1]),receipt=Path.GetFullPath(args[2]);
var log=new RecoveryEvidence(receipt+".events.jsonl");
try
{
    var input=JsonSerializer.Deserialize<SimulationRequest>(File.ReadAllBytes(manifestPath))??throw new InvalidDataException();
    if(input.Manifest.TimeoutSeconds is <1 or >60)throw new InvalidDataException("测试窗口最大60秒。");
    var store=new SimulationResourceStore(input.Current){FailUndoKey=input.FailUndoKey};
    var journal=new RecoveryJournal(receipt+".journal");var digest=journal.SaveManifest(input.Manifest);
    var timer=Stopwatch.StartNew();
    using var self=Process.GetCurrentProcess();
    bool administrator=OperatingSystem.IsWindows()&&new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    File.WriteAllText(receipt+".ready.json",JsonSerializer.Serialize(new{Pid=Environment.ProcessId,StartUtcTicks=self.StartTime.ToUniversalTime().Ticks,input.Manifest.RunId,ManifestDigest=digest,Mode="SIMULATION_ONLY",Administrator=administrator,NetworkWriteCapability=false,DeadlineSeconds=input.Manifest.TimeoutSeconds}));
    log.Record("recovery","Watchdog","Ready",pid:Environment.ProcessId);
    string trigger="Timeout";
    while(timer.Elapsed.TotalSeconds<input.Manifest.TimeoutSeconds)
    {
        if(input.Watched is not null)
        {
            try
            {
                using var p=Process.GetProcessById(input.Watched.Pid);
                if(p.HasExited||p.StartTime.ToUniversalTime().Ticks!=input.Watched.StartUtcTicks){trigger="OwnedProcessExitedOrPidReused";break;}
            }
            catch(ArgumentException){trigger="OwnedProcessExited";break;}
            catch{trigger="ProcessIdentityUnverifiable";break;}
        }
        await Task.Delay(100);
    }
    log.Record("recovery",trigger,"RollingBack");
    var verified=journal.LoadManifest(digest);
    var result=NetworkRollback.Execute(verified,store,journal.Checkpoint);
    File.WriteAllText(receipt,JsonSerializer.Serialize(new{Mode="SIMULATION_ONLY",Pid=Environment.ProcessId,Trigger=trigger,ElapsedMs=timer.ElapsedMilliseconds,Result=result,FinalState=store.Snapshot(),NetworkMutation=false},new JsonSerializerOptions{WriteIndented=true}));
    if(result.Status=="PASS"&&input.TaskName is not null)
    {try{RecoveryTaskCleanup.RemoveCompletedSimulation(input.TaskName,input.Manifest.RunId,manifestPath,receipt);File.WriteAllText(receipt+".cleanup.json",JsonSerializer.Serialize(new{TaskRemoved=true}));}catch(Exception error){log.Record("recovery","TaskCleanup","RecoveryRequired",error);}}
    return result.Status=="PASS"?0:1;
}
catch(Exception error)
{
    log.Record("recovery","Watchdog","Blocked",error);
    File.WriteAllText(receipt,JsonSerializer.Serialize(new{Mode="SIMULATION_ONLY",Error=error.GetType().Name,Code=error.HResult,NetworkMutation=false}));return 1;
}
record WatchedProcess(int Pid,long StartUtcTicks);
record SimulationRequest(RecoveryManifest Manifest,NetworkResource[] Current,string? FailUndoKey,WatchedProcess? Watched,string? TaskName=null);

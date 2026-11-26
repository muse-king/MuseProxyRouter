using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
namespace MuseProxyRouterV2.Core;
public sealed record ComponentIdentity(string ExePath,string Sha256);
public sealed class SingBoxProvider(ComponentIdentity identity,string candidateDirectory):IRoutingProvider,IRoutingHealth
{
    private readonly SemaphoreSlim gate=new(1,1);
    private readonly RecoveryEvidence evidence=new(Path.Combine(candidateDirectory,"sing-box-recovery.jsonl"));
    private Process? owned;private string? candidatePath;
    private GuardProof? recovery;
    private OwnedResourceLedger? ownership;
    private OwnedWindowsSession? networkOwnership;
    public string? RunId=>recovery?.RunId;
    internal void BindRecovery(GuardProof proof,SafetyInputs inputs)
    {
        if(inputs.Simulation||!inputs.OwnerNetworkAuthorized||!inputs.AdministratorVerified||!inputs.BackendQualified||!inputs.ExecutionQualified||!inputs.RecoveryPrivilegeVerified||
            proof.Mode!="AUTHORIZED_LIVE"||!proof.Ready||!proof.IdentityVerified||!proof.RecoveryPrivilegeVerified)
            throw new UnauthorizedAccessException("真实恢复保护未通过。");
        recovery=proof;
        if(proof.OwnedRequestPath is null)throw new UnauthorizedAccessException("创建侧独立恢复检查点缺失。");
        networkOwnership=new(proof.OwnedRequestPath,new WindowsSessionObserver());
        ownership=new(proof.RunId,Path.Combine(candidateDirectory,"owned-artifacts.jsonl"));
    }
    private void RequireRecoveryForTun(string json)
    {
        using var doc=JsonDocument.Parse(json);
        bool tun=doc.RootElement.TryGetProperty("inbounds",out var inbounds)&&inbounds.EnumerateArray().Any(x=>x.TryGetProperty("type",out var kind)&&kind.GetString()=="tun");
        if(!tun)return;
        if(!OperatingSystem.IsWindows()||recovery is null||recovery.Deadline is null||recovery.Deadline<=DateTimeOffset.UtcNow)
            throw new UnauthorizedAccessException("TUN需要有效独立恢复保护；本轮未开启。");
        if(inbounds.EnumerateArray().Any(x=>x.GetProperty("type").GetString()=="tun"&&x.GetProperty("interface_name").GetString()!="MuseV2-"+recovery.RunId))
            throw new InvalidDataException("TUN名称未绑定本次恢复实例。");
        using var worker=Process.GetProcessById(recovery.WorkerPid);
        if(worker.HasExited||worker.StartTime.ToUniversalTime().Ticks!=recovery.WorkerStartUtcTicks||
            !new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("恢复身份或当前权限失效。");
    }
    public bool IsAlive=>owned is not null&&!owned.HasExited;
    public bool EvidenceWriteFailed=>evidence.WriteFailed;
    private void ValidateIdentity()
    {
        if(!Path.IsPathFullyQualified(identity.ExePath)||!identity.ExePath.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("需要绝对EXE路径。");
        using var file=File.OpenRead(identity.ExePath);
        if(!Convert.ToHexString(SHA256.HashData(file)).Equals(identity.Sha256,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("执行组件身份不一致。");
    }
    public async Task StartAsync(string json,CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            if(owned is not null)throw new InvalidOperationException("已有自有核心，必须先清理。");
            try
            {
                cancellation.ThrowIfCancellationRequested();RequireRecoveryForTun(json);ValidateIdentity();Directory.CreateDirectory(candidateDirectory);
                candidatePath=Path.Combine(candidateDirectory,"routing-"+Guid.NewGuid().ToString("N")+".json");
                await File.WriteAllTextAsync(candidatePath,json,cancellation);
                ownership?.RecordArtifact("Config",candidatePath,Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(candidatePath))));
                ManagedProcessLifetime.EnsureOwnerJob();
                var start=new ProcessStartInfo(identity.ExePath){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(identity.ExePath)!,RedirectStandardOutput=true,RedirectStandardError=true};
                foreach(var argument in new[]{"run","-c",candidatePath})start.ArgumentList.Add(argument);
                owned=Process.Start(start)??throw new InvalidOperationException("核心未启动。");
                networkOwnership?.RecordProcess(new(owned.Id,owned.StartTime.ToUniversalTime().Ticks,identity.ExePath,identity.Sha256,Environment.ProcessId));
                ownership?.RecordArtifact("Process",owned.Id+"|"+owned.StartTime.ToUniversalTime().Ticks+"|"+identity.ExePath,identity.Sha256);
                owned.OutputDataReceived+=(_,_)=>{};owned.ErrorDataReceived+=(_,_)=>{};owned.BeginOutputReadLine();owned.BeginErrorReadLine();
                evidence.Record("sing-box","Start","Starting",pid:owned.Id);
                await Task.Delay(500,cancellation);
                if(owned.HasExited)throw new IOException("执行组件提前退出。");
                networkOwnership?.ObserveCreated();
                evidence.Record("sing-box","Start","ActiveUnverified",pid:owned.Id);
            }
            catch(Exception original)
            {
                evidence.Record("sing-box","Start","Faulted",original);
                try{await Cleanup();}catch(Exception cleanup){throw new AggregateException(original,cleanup);}
                throw;
            }
        }
        finally{gate.Release();}
    }
    private async Task Cleanup()
    {
        try
        {
            if(owned is not null)
            {
                if(!owned.HasExited){owned.Kill();using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(5));await owned.WaitForExitAsync(timeout.Token);}
                owned.Dispose();owned=null;
            }
            if(candidatePath is not null&&File.Exists(candidatePath))File.Delete(candidatePath);
            candidatePath=null;evidence.Record("sing-box","Cleanup","ProcessCleanedNetworkUnverified");
        }
        catch(Exception error){evidence.Record("sing-box","Cleanup","RecoveryRequired",error);throw;}
    }
    public async Task StopAsync(CancellationToken cancellation)
    {
        // Once rollback begins, caller cancellation must not abandon cleanup.
        await gate.WaitAsync();try{await Cleanup();}finally{gate.Release();}
    }
}

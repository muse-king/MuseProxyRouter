using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MuseProxyRouterV2.Core;

public sealed record GatewayCredential(string User, string Password);
public static class Gateway01
{
    public const string Address="192.168.170.10";
    public const int Port=15335;
}
public static class GatewaySecrets
{
    private sealed record BoundCredential(int Version,string Address,int Port,GatewayCredential Credential);
    public static void ImportLocalXrayConfiguration(string source, string destination)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("凭据仅适用于Windows当前用户。");
        if (File.Exists(destination)) throw new IOException("已有安全凭据，未覆盖。");
        using var doc = JsonDocument.Parse(File.ReadAllBytes(source));
        var endpoints = doc.RootElement.GetProperty("outbounds").EnumerateArray()
            .Where(x => x.GetProperty("protocol").GetString() == "socks")
            .Select(x => x.GetProperty("settings"))
            .Where(x => x.TryGetProperty("address",out var a) && a.GetString()==Gateway01.Address && x.GetProperty("port").GetInt32()==Gateway01.Port).ToArray();
        if (endpoints.Length != 1) throw new InvalidDataException("需要唯一、明确的 Gateway 01 认证入口。");
        var secret = new GatewayCredential(endpoints[0].GetProperty("user").GetString()!,endpoints[0].GetProperty("pass").GetString()!);
        Save(secret,destination);
    }
    public static void Save(GatewayCredential secret,string destination, GatewayLine line = GatewayLine.A)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        if(File.Exists(destination))throw new IOException("已有安全凭据，未覆盖。");
        if (string.IsNullOrEmpty(secret.User)||string.IsNullOrEmpty(secret.Password)) throw new InvalidDataException("认证配置不完整。");
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(new BoundCredential(1,DualLineRouting.Address(line),Gateway01.Port,secret));
        try
        {
            byte[] encrypted = ProtectedData.Protect(plain,null,DataProtectionScope.CurrentUser);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(destination))!);
            using var stream = new FileStream(destination,FileMode.CreateNew,FileAccess.Write,FileShare.None);
            stream.Write(encrypted); stream.Flush(true);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
    public static GatewayCredential Load(string path, GatewayLine line = GatewayLine.A, Action<string>? stageChanged=null)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("凭据仅适用于Windows当前用户。");
        var stage="ReadFile";
        byte[]? plain=null;
        try{
            stageChanged?.Invoke($"XrayCredentials.{line}.{stage}");
            var encrypted=File.ReadAllBytes(path);
            stage="Decrypt";stageChanged?.Invoke($"XrayCredentials.{line}.{stage}");
            plain=ProtectedData.Unprotect(encrypted,null,DataProtectionScope.CurrentUser);
            stage="ValidateBinding";stageChanged?.Invoke($"XrayCredentials.{line}.{stage}");
            var saved=JsonSerializer.Deserialize<BoundCredential>(plain);
            if(saved is not {Version:1,Credential:not null} || saved.Address!=DualLineRouting.Address(line) || saved.Port!=Gateway01.Port ||
                string.IsNullOrEmpty(saved.Credential.User)||string.IsNullOrEmpty(saved.Credential.Password))
                throw new InvalidDataException("凭据未绑定所选 Gateway；请独立安全导入，不复用其他网关凭据。");
            return saved.Credential;
        }
        catch(Exception error) when(error is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {throw new CredentialReadException(line,path,stage,error);}
        finally{if(plain is not null)CryptographicOperations.ZeroMemory(plain);}
    }
}
public sealed class CredentialReadException : IOException
{
    public GatewayLine Line {get;}
    public string CredentialPath {get;}
    public string Operation {get;}
    public string Failure {get;}
    public CredentialReadException(GatewayLine line,string path,string operation,Exception error):base("加密凭据读取失败；未创建、替换或重新生成凭据。",error)
    {
        Line=line;CredentialPath=path;Operation=operation;HResult=error.HResult;
        Failure=error switch {DirectoryNotFoundException=>"MissingDirectory",FileNotFoundException=>"MissingFile",UnauthorizedAccessException=>"AccessDenied",CryptographicException=>"DecryptionFailed",JsonException=>"InvalidData",_=>"ReadFailed"};
    }
}
public static class XrayConfiguration
{
    public const int Port=20808;
    public static string Generate(GatewayCredential credential)
    {
        if(string.IsNullOrEmpty(credential.User)||string.IsNullOrEmpty(credential.Password))throw new InvalidDataException("需要认证凭据。");
        return JsonSerializer.Serialize(new
        {
            log=new{loglevel="none"},
            inbounds=new[]{new{tag="muse-local",listen="127.0.0.1",port=Port,protocol="http",settings=new{}}},
            // Only gateway outbound; no direct fallback is present in this local transport core.
            outbounds=new[]{new{tag="gateway",protocol="socks",settings=new{address=Gateway01.Address,port=Gateway01.Port,user=credential.User,pass=credential.Password}}}
        });
    }
    public static bool PortFree()=>!IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x=>x.Port==Port)
        &&!IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners().Any(x=>x.Port==Port);
}
public enum CoreState{Stopped,Starting,LocalReady,Faulted,RecoveryRequired}
public interface IXrayCore
{Task StartAsync(CancellationToken token=default);Task StopAsync();CoreState State{get;}string StartStage=>"XrayStart";}
public sealed class XrayManager(ComponentIdentity identity,string secretsPath,string? gatewayBSecretsPath=null,int legacyPort=XrayConfiguration.Port,GatewayRuntimePlan? runtimePlan=null):IAsyncDisposable,IXrayCore
{
    private OwnedWindowsSession? networkRecovery;
    internal void BindOwnedRecovery(string path)=>networkRecovery=new(path,new WindowsSessionObserver());
    public string StartStage { get; private set; } = "Idle";
    public bool DualLineEnabled => gatewayBSecretsPath is not null;
    private int[] CorePorts => runtimePlan?.Ports ?? (DualLineEnabled ? [legacyPort,20818,20819] : [XrayConfiguration.Port]);
    private bool PortsFree()=>CorePorts.All(DualLineRouting.PortFree);
    private readonly SemaphoreSlim gate=new(1,1);private Process? owned;private CoreState state;
    private readonly SemaphoreSlim rescueGate=new(1,1);private bool rescueUsed;
    public async Task<bool> TryRescueOnceAsync(Func<CancellationToken,Task<bool>> actualHealth,CancellationToken token=default)
    {
        await rescueGate.WaitAsync(token);
        try
        {
            if(rescueUsed||owned is null||!owned.HasExited||State!=CoreState.Faulted)return false;
            rescueUsed=true;evidence.Record("xray","SelfHeal","AttemptOnce");
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);limit.CancelAfter(TimeSpan.FromSeconds(20));
            try{await StopAsync();await StartAsync(limit.Token);if(await actualHealth(limit.Token)){evidence.Record("xray","SelfHeal","ProxyVerified");return true;}}
            catch(Exception error){evidence.Record("xray","SelfHeal","Failed",error);}
            await StopAsync();return false;
        }
        finally{rescueGate.Release();}
    }
    private readonly RecoveryEvidence evidence=new(Path.Combine(AppContext.BaseDirectory,"diagnostics","xray-recovery.jsonl"));
    public int? OwnedPid=>owned is not null&&!owned.HasExited?owned.Id:null;
    internal Capture.VerifiedProcessIdentity CaptureControlIdentity()
    {
        if(owned is null||owned.HasExited)throw new InvalidOperationException("Managed Xray unavailable");
        var expected=new Capture.VerifiedProcessIdentity(owned.Id,owned.StartTime.ToUniversalTime().ToFileTimeUtc(),Path.GetFullPath(identity.ExePath));
        var actual=Capture.Native.ReadProcessIdentity(owned.Id);
        if(!expected.Same(actual)||owned.HasExited)throw new InvalidDataException("Managed Xray lifetime mismatch");
        return actual;
    }
    public CoreState State
    {get{if(state==CoreState.LocalReady&&OwnedPid is null){state=CoreState.Faulted;evidence.Record("xray","UnexpectedExit","Faulted",pid:owned?.Id,exitCode:owned?.ExitCode);}return state;}}
    public bool EvidenceWriteFailed=>evidence.WriteFailed;
    private ProcessStartInfo Command(bool check)
    {
        using var file=File.OpenRead(identity.ExePath);
        if(!Convert.ToHexString(SHA256.HashData(file)).Equals(identity.Sha256,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Xray构建身份不匹配。");
        var p=new ProcessStartInfo(identity.ExePath){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=Path.GetDirectoryName(identity.ExePath)!};
        p.ArgumentList.Add("run");if(check)p.ArgumentList.Add("-test");p.ArgumentList.Add("-config");p.ArgumentList.Add("stdin:");return p;
    }
    private static Process Start(ProcessStartInfo info)
    {
        ManagedProcessLifetime.EnsureOwnerJob();
        var p=Process.Start(info)??throw new InvalidOperationException("Xray未启动。");
        // Do not retain raw core output: it may include configuration-related data.
        p.OutputDataReceived+=(_,_)=>{};p.ErrorDataReceived+=(_,_)=>{};p.BeginOutputReadLine();p.BeginErrorReadLine();return p;
    }
    public async Task StartAsync(CancellationToken token=default)
    {
        await gate.WaitAsync(token);
        try
        {
            if(OwnedPid is not null)return;
            if(owned is not null)throw new InvalidOperationException("先清理旧的自有核心。");
            StartStage="XrayPorts";
            if(!PortsFree()){var conflict=new IOException("所需本地端口已使用；未操作现有服务。");evidence.Record("xray","PortCheck","Blocked",conflict);throw conflict;}
            state=CoreState.Starting;
            try
            {
                StartStage="XrayCredentials";
                string json=runtimePlan?.Generate() ?? (DualLineEnabled ? DualLineRouting.Generate(GatewaySecrets.Load(secretsPath,GatewayLine.A,s=>StartStage=s),GatewaySecrets.Load(gatewayBSecretsPath!,GatewayLine.B,s=>StartStage=s),legacyPort) : XrayConfiguration.Generate(GatewaySecrets.Load(secretsPath,GatewayLine.A,s=>StartStage=s)));
                StartStage="XrayConfigurationGenerated";
                evidence.Record("xray","Start","Starting");
                StartStage="XrayConfigValidation";
                using(var validator=Start(Command(true)))
                {
                    try{await validator.StandardInput.WriteAsync(json.AsMemory(),token);validator.StandardInput.Close();using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);deadline.CancelAfter(TimeSpan.FromSeconds(10));await validator.WaitForExitAsync(deadline.Token);if(validator.ExitCode!=0)throw new InvalidDataException("Xray配置校验失败。");}
                    finally{if(!validator.HasExited){validator.Kill();await validator.WaitForExitAsync();}}
                }
                StartStage="XrayProcess";
                owned=Start(Command(false));
                networkRecovery?.RecordProcess(new(owned.Id,owned.StartTime.ToUniversalTime().Ticks,identity.ExePath,identity.Sha256,Environment.ProcessId));
                await owned.StandardInput.WriteAsync(json.AsMemory(),token);owned.StandardInput.Close();
                StartStage="XrayListen";
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(TimeSpan.FromSeconds(8));
                while(true)
                {
                    if(owned.HasExited)throw new IOException("Xray启动后提前退出。");
                    try{foreach(var port in CorePorts){using var client=new TcpClient();await client.ConnectAsync(IPAddress.Loopback,port,timeout.Token);}state=CoreState.LocalReady;evidence.Record("xray","Listen","LocalReady",pid:owned.Id);break;}
                    catch(SocketException){await Task.Delay(100,timeout.Token);}
                }
            }
            catch(Exception original)
            {
                state=CoreState.Faulted;evidence.Record("xray","Start","Faulted",original);
                try{await Cleanup();}catch(Exception cleanup){throw new AggregateException(original,cleanup);}
                throw;
            }
        }
        finally{gate.Release();}
    }
    private async Task Cleanup()
    {
        if(owned is null)return;
        try
        {
            if(!owned.HasExited){owned.Kill();using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(5));await owned.WaitForExitAsync(limit.Token);}
            var deadline=DateTime.UtcNow.AddSeconds(5);
            while(!PortsFree())
            {if(DateTime.UtcNow>=deadline)throw new TimeoutException("自有核心已退出，但端点释放未确认；禁止自动重启。");await Task.Delay(50);}
            owned.Dispose();owned=null;
        }
        catch(Exception error){state=CoreState.RecoveryRequired;evidence.Record("xray","Cleanup","RecoveryRequired",error);throw;}
    }
    public async Task StopAsync(){await gate.WaitAsync();try{await Cleanup();state=CoreState.Stopped;evidence.Record("xray","Stop","Stopped");}finally{gate.Release();}}
    public async ValueTask DisposeAsync()=>await StopAsync();
}

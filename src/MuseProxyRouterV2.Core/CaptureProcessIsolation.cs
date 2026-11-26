using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using C=MuseProxyRouterV2.Core.Capture;

namespace MuseProxyRouterV2.Core;

public sealed record CaptureProcessPlan(string RunId,string Directory,OwnedProcessClaim Manager,ComponentIdentity Host,
    C.ExactTestScope Scope,DateTimeOffset Deadline,string Mode="MOCK",string Fault="None",bool OwnerAuthorized=false,
    OwnedProcessClaim? Client=null,ComponentIdentity? Recovery=null,bool SharedQueue=false)
{
    public string PathOf(string name)=>Path.Combine(Directory,name);
    public void Validate()
    {
        Scope.Validate();
        if(!Guid.TryParseExact(RunId,"N",out _)||!Path.IsPathFullyQualified(Directory)||Path.GetFileName(Directory)!=RunId||
            !Path.IsPathFullyQualified(Host.ExePath)||Host.Sha256.Length!=64||Mode is not ("MOCK" or "NATIVE")||
            Fault is not ("None" or "Hang" or "WorkerCrash")||Mode=="NATIVE"&&Fault!="None"||
            Recovery is null||!Path.IsPathFullyQualified(Recovery.ExePath)||Recovery.Sha256.Length!=64||
            Deadline>DateTimeOffset.UtcNow.AddSeconds(60)||Deadline<=DateTimeOffset.UtcNow)
            throw new InvalidDataException("捕获测试实例/范围/截止时间无效。");
        CaptureProcessIdentity.RequireAlive(Manager);
        if(Client is not null&&Path.GetFileName(Client.ExePath)!="MuseProxyRouterV2.Tests.exe")throw new InvalidDataException("测试只允许专用 fixture，不允许 ChatGPT/Codex/Chrome。");
    }
    public static CaptureProcessPlan Load(string path)=>JsonSerializer.Deserialize<CaptureProcessPlan>(File.ReadAllBytes(path))??throw new InvalidDataException();
    public static void Save(string path,object value)
    {var temporary=path+"."+Guid.NewGuid().ToString("N")+".tmp";try{File.WriteAllBytes(temporary,JsonSerializer.SerializeToUtf8Bytes(value));File.Move(temporary,path,true);}finally{if(File.Exists(temporary))File.Delete(temporary);}}
}

public sealed record CaptureHostIdentity(string RunId,OwnedProcessClaim Process,string Mode,string Role,string PlanSHA256);
public sealed record CaptureHostState(string RunId,int Pid,long StartUtcTicks,string Mode,int Handles,int ListenerPort,string Phase,string? HandleToken=null);
public sealed record CaptureEmergencyResult(string Status,string Trigger,bool ProcessExited,bool ResourceReleased,string Mode,string HandleEvidence,string[] Errors);

public static class CaptureProcessIdentity
{
    public static OwnedProcessClaim Current()
    {using var p=Process.GetCurrentProcess();var path=Environment.ProcessPath??throw new InvalidDataException();return new(p.Id,p.StartTime.ToUniversalTime().Ticks,path,Hash(path),WindowsRecoveryCommands.QueryParent(p.Id));}
    public static string Hash(string path)=>Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
    public static bool Alive(OwnedProcessClaim claim)
    {
        try {using var p=Process.GetProcessById(claim.Pid);return !p.HasExited&&p.StartTime.ToUniversalTime().Ticks==claim.StartUtcTicks;}
        catch(ArgumentException){return false;}
    }
    public static void RequireAlive(OwnedProcessClaim claim)
    {
        if(claim.Pid<=0||claim.StartUtcTicks<=0||claim.ParentPid<=0||!Path.IsPathFullyQualified(claim.ExePath)||claim.Sha256.Length!=64)
            throw new InvalidDataException("进程身份不完整。");
        using var p=Process.GetProcessById(claim.Pid);
        if(p.HasExited||p.StartTime.ToUniversalTime().Ticks!=claim.StartUtcTicks||
            !string.Equals(p.MainModule?.FileName,claim.ExePath,StringComparison.OrdinalIgnoreCase)||Hash(claim.ExePath)!=claim.Sha256||
            WindowsRecoveryCommands.QueryParent(claim.Pid)!=claim.ParentPid)
            throw new InvalidDataException("进程 PID/启动时间/路径/哈希/父进程不一致。");
    }
    public static CaptureHostIdentity VerifyHost(CaptureProcessPlan plan,string planPath)
    {
        var identity=JsonSerializer.Deserialize<CaptureHostIdentity>(File.ReadAllBytes(plan.PathOf("host.identity.json")))??throw new InvalidDataException();
        if(identity.RunId!=plan.RunId||identity.Role!="CAPTURE_TEST_HOST"||identity.Mode!=plan.Mode||
            identity.PlanSHA256!=Hash(planPath)||identity.Process.ParentPid!=plan.Manager.Pid||
            identity.Process.ExePath!=plan.Host.ExePath||identity.Process.Sha256!=plan.Host.Sha256||identity.Process.Pid==plan.Manager.Pid)
            throw new InvalidDataException("捕获所属进程不是本次独立子进程。");
        return identity;
    }
    public static void RequireHostCommand(int pid,string planPath)
        =>RequireCommand(pid,"--capture-test-host",planPath);
    public static void RequireCommand(int pid,string option,string planPath)
    {
        string command=Convert.ToString(WindowsRecoveryCommands.ProcessProperty(pid,"CommandLine"))!.Trim();
        int count;IntPtr block=CommandLineToArgvW(command,out count);if(block==IntPtr.Zero)throw new InvalidDataException("捕获子进程命令无法核验。");
        try
        {
            var args=Enumerable.Range(0,count).Select(i=>System.Runtime.InteropServices.Marshal.PtrToStringUni(System.Runtime.InteropServices.Marshal.ReadIntPtr(block,i*IntPtr.Size))).ToArray();
            if(count!=3||args[1]!=option||!string.Equals(args[2],Path.GetFullPath(planPath),StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("当前进程不是该 RunId 的独立捕获角色。");
        }
        finally{LocalFree(block);}
    }
    [System.Runtime.InteropServices.DllImport("shell32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]private static extern IntPtr CommandLineToArgvW(string command,out int count);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")]private static extern IntPtr LocalFree(IntPtr memory);
}

/// <summary>Headless mode of the existing WPF executable; no new project and no driver/service changes.</summary>
public static class CaptureTestHost
{
    public static async Task<int> Run(string planPath)
    {
        CaptureProcessPlan? plan=null;C.Router? router=null;CaptureLease? lease=null;C.NetworkDiagnostics? diagnostics=null;
        try
        {
            plan=CaptureProcessPlan.Load(planPath);plan.Validate();
            var self=CaptureProcessIdentity.Current();
            if(self.ExePath!=plan.Host.ExePath||self.Sha256!=plan.Host.Sha256||self.ParentPid!=plan.Manager.Pid)
                throw new InvalidDataException("捕获子进程二进制/父进程身份不匹配。");
            CaptureProcessPlan.Save(plan.PathOf("host.identity.json"),new CaptureHostIdentity(plan.RunId,self,plan.Mode,"CAPTURE_TEST_HOST",CaptureProcessIdentity.Hash(planPath)));
            CaptureProcessPlan.Save(plan.PathOf("host.state.json"),new CaptureHostState(plan.RunId,self.Pid,self.StartUtcTicks,plan.Mode,0,0,"AwaitingIndependentGuard"));
            // No listener or handle exists until a separately identified watchdog acknowledges this exact child.
            while(!File.Exists(plan.PathOf("guard.ready.json")))
            {if(DateTimeOffset.UtcNow>=plan.Deadline)throw new TimeoutException("独立止捕没有就绪。");await Task.Delay(50);}
            var guard=JsonSerializer.Deserialize<OwnedProcessClaim>(File.ReadAllBytes(plan.PathOf("guard.ready.json")))??throw new InvalidDataException();
            CaptureProcessIdentity.RequireAlive(guard);
            if(guard.ExePath!=plan.Recovery!.ExePath||guard.Sha256!=plan.Recovery.Sha256)throw new InvalidDataException("独立止捕组件身份不匹配。");
            bool Qualified()
            {
                if(plan.Mode!="NATIVE"||!plan.OwnerAuthorized||!C.Router.IsAdministrator||DateTimeOffset.UtcNow>=plan.Deadline||plan.Client is null)return false;
                CaptureProcessIdentity.RequireAlive(guard);CaptureProcessIdentity.RequireAlive(plan.Client);
                CaptureProcessIdentity.RequireCommand(plan.Client.Pid,"--capture-client-bind",planPath);
                var reservation=JsonSerializer.Deserialize<CaptureClientReservation>(File.ReadAllBytes(plan.PathOf("client.reservation.json")))??throw new InvalidDataException();
                return reservation.RunId==plan.RunId&&reservation.Client==plan.Client&&reservation.Scope==plan.Scope&&reservation.Exclusive&&ExistingCaptureDriver.Ready();
            }
            if(plan.Mode=="NATIVE")
            {
                if(!Qualified())throw new UnauthorizedAccessException("真实捕获未授权、权限不足或独占测试连接/独立停止资格无效。");
                lease=new CaptureLease();
                var config=new C.RouterConfig{ProxyHost="127.0.0.1",ProxyPort=XrayConfiguration.Port,Rules=[new(){ProcessName=Path.GetFileName(plan.Client!.ExePath),ProcessPath=plan.Client.ExePath,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY}]};
                diagnostics=new(new C.DiagnosticOptions(plan.PathOf("diagnostics")));
                using var authorization=C.CaptureAuthorization.Enter(Qualified);
                router=plan.SharedQueue?C.SharedCapture.Create(config,diagnostics):new(config,_=>{},diagnostics:diagnostics,testScope:plan.Scope,testOwner:plan.Client);
                await router.StartAsync();
                CaptureProcessPlan.Save(plan.PathOf("native-open.json"),new{plan.RunId,plan.SharedQueue,Filter=plan.SharedQueue?C.SharedCapture.Filter:plan.Scope.Generate(router.ListenerPort),Handles=router.OpenCaptureHandles,Handle=router.CaptureHandleToken,NoInstall=true,DriverReady=ExistingCaptureDriver.Ready()});
            }
            CaptureProcessPlan.Save(plan.PathOf("host.state.json"),new CaptureHostState(plan.RunId,self.Pid,self.StartUtcTicks,plan.Mode,plan.Mode=="MOCK"?1:router!.OpenCaptureHandles,router?.ListenerPort??0,"Active",plan.Mode=="MOCK"?"MOCK_HANDLE":router!.CaptureHandleToken));
            if(plan.Fault=="Hang") {await Task.Delay(Timeout.Infinite);return 9;} // independent watcher must terminate this fixture
            if(plan.Fault=="WorkerCrash")throw new IOException("MOCK_CAPTURE_WORKER_CRASH");
            while(DateTimeOffset.UtcNow<plan.Deadline&&!File.Exists(plan.PathOf("stop.request.json")))
            {
                if(!CaptureProcessIdentity.Alive(guard)||router is not null&&!router.Running)break;
                await Task.Delay(50);
            }
            if(router is not null){await router.StopAsync();CaptureProcessPlan.Save(plan.PathOf("native-close.json"),new{plan.RunId,Handles=router.OpenCaptureHandles,CloseAcknowledged=router.LastCaptureCloseAcknowledged,ListenerPort=router.ListenerPort,State=router.State.ToString(),Diagnostics=diagnostics!.Snapshot()});}
            CaptureProcessPlan.Save(plan.PathOf("host.state.json"),new CaptureHostState(plan.RunId,self.Pid,self.StartUtcTicks,plan.Mode,0,0,"Stopped"));
            return 0;
        }
        catch(Exception error)
        {if(plan is not null)CaptureProcessPlan.Save(plan.PathOf("host.error.json"),new{plan.RunId,Error=error.GetType().Name,Code=error.HResult});return 1;}
        finally {if(router is not null)await router.DisposeAsync();if(diagnostics is not null)await diagnostics.DisposeAsync();lease?.Dispose();}
    }
}

public sealed record CaptureClientReservation(string RunId,OwnedProcessClaim Client,C.ExactTestScope Scope,bool Exclusive);

/// <summary>Existing tests EXE owns an exclusive bound socket. Native connect waits for authorized, owned capture readiness.</summary>
public static class CaptureFixtureClient
{
    public static async Task<int> Run(string planPath)
    {
        var plan=CaptureProcessPlan.Load(planPath);plan.Validate();var self=CaptureProcessIdentity.Current();
        if(Path.GetFileName(self.ExePath)!="MuseProxyRouterV2.Tests.exe"||self.ParentPid!=plan.Manager.Pid)
            throw new InvalidDataException("不是本次专用测试客户端。");
        using var socket=new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,System.Net.Sockets.SocketType.Stream,System.Net.Sockets.ProtocolType.Tcp);
        socket.ExclusiveAddressUse=true;socket.Bind(new System.Net.IPEndPoint(plan.Scope.Key.Local,plan.Scope.LocalPort));
        CaptureProcessPlan.Save(plan.PathOf("client.reservation.json"),new CaptureClientReservation(plan.RunId,self,plan.Scope,socket.ExclusiveAddressUse));
        var clock=Stopwatch.StartNew();double remaining=Math.Min(60,(plan.Deadline-DateTimeOffset.UtcNow).TotalSeconds);bool connected=false;
        while(clock.Elapsed.TotalSeconds<remaining&&!File.Exists(plan.PathOf("client.stop.json")))
        {
            if(!CaptureProcessIdentity.Alive(plan.Manager))break;
            if(!connected&&plan.Mode=="NATIVE"&&plan.OwnerAuthorized&&File.Exists(plan.PathOf("host.state.json")))
            {
                var state=JsonSerializer.Deserialize<CaptureHostState>(File.ReadAllBytes(plan.PathOf("host.state.json")))!;
                if(state.Mode=="NATIVE"&&state.Phase=="Active"&&state.Handles==1&&state.RunId==plan.RunId)
                {
                    var owner=CaptureProcessIdentity.VerifyHost(plan,planPath);CaptureProcessIdentity.RequireAlive(owner.Process);
                    using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(Math.Max(.1,remaining-clock.Elapsed.TotalSeconds)));
                    await socket.ConnectAsync(new System.Net.IPEndPoint(plan.Scope.Key.Remote,plan.Scope.RemotePort),stop.Token);connected=true;
                    using var stream=new System.Net.Sockets.NetworkStream(socket,ownsSocket:false);
                    using var tls=new System.Net.Security.SslStream(stream,leaveInnerStreamOpen:true);
                    await tls.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions{TargetHost="api.ipify.org"},stop.Token);
                    var request=System.Text.Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n");
                    await tls.WriteAsync(request,stop.Token);
                    using var received=new MemoryStream();var buffer=new byte[4096];int count;
                    while((count=await tls.ReadAsync(buffer,stop.Token))!=0){received.Write(buffer,0,count);if(received.Length>16384)throw new InvalidDataException("Fixture response exceeds metadata limit");}
                    var text=System.Text.Encoding.ASCII.GetString(received.ToArray());var body=text.Split("\r\n\r\n",2).Last().Trim();
                    var status=text.Split('\r')[0];var publicExit=System.Net.IPAddress.TryParse(body,out var ip)?ip.ToString():null;
                    CaptureProcessPlan.Save(plan.PathOf("client.result.json"),new{plan.RunId,Pid=self.Pid,Local=socket.LocalEndPoint?.ToString(),Target=socket.RemoteEndPoint?.ToString(),TlsValidated=true,HttpStatus=status,SentBytes=request.Length,ReceivedBytes=received.Length,PublicExit=publicExit,Success=status.StartsWith("HTTP/1.1 200")&&publicExit is not null});
                    break;
                }
            }
            await Task.Delay(50);
        }
        return 0;
    }
}

/// <summary>Independent process, only terminates a verified capture test child. Never writes network state.</summary>
public static class CaptureEmergencyStop
{
    public static async Task<CaptureEmergencyResult> Stop(string planPath,string trigger,bool immediate=false)
    {
        var plan=CaptureProcessPlan.Load(planPath);
        try
        {
            var identity=CaptureProcessIdentity.VerifyHost(plan,planPath);
            return await StopVerified(plan,planPath,identity,trigger,immediate);
        }
        catch(Exception error){return new("BLOCKED",trigger,false,false,plan.Mode,"UNVERIFIED",[error.GetType().Name+"/0x"+error.HResult.ToString("X8")]);}
    }
    private static async Task<CaptureEmergencyResult> StopVerified(CaptureProcessPlan plan,string planPath,CaptureHostIdentity identity,string trigger,bool immediate,Process? pinned=null)
    {
        try
        {
            if(immediate&&pinned is not null)
            {
                // Identity, command role and the OS process handle were pinned before Ready.
                // The timeout path must not wait for a new PowerShell/CIM metadata query.
                if(!pinned.HasExited){pinned.Kill();if(!pinned.WaitForExit(5000))throw new TimeoutException("超时停止未确认退出。");}
                CaptureProcessPlan.Save(plan.PathOf("stop.request.json"),new{plan.RunId,Trigger=trigger});
                return ConfirmReleased(plan,identity,trigger);
            }
            if(CaptureProcessIdentity.Alive(identity.Process))
            {CaptureProcessIdentity.RequireAlive(identity.Process);CaptureProcessIdentity.RequireHostCommand(identity.Process.Pid,planPath);}
            CaptureProcessPlan.Save(plan.PathOf("stop.request.json"),new{plan.RunId,Trigger=trigger});
            var wait=DateTime.UtcNow.AddMilliseconds(immediate?0:500);
            while(CaptureProcessIdentity.Alive(identity.Process)&&DateTime.UtcNow<wait)await Task.Delay(25);
            if(CaptureProcessIdentity.Alive(identity.Process))
            {
                CaptureProcessIdentity.RequireAlive(identity.Process);
                using var child=Process.GetProcessById(identity.Process.Pid);_=child.Handle;
                if(child.StartTime.ToUniversalTime().Ticks!=identity.Process.StartUtcTicks||child.MainModule?.FileName!=identity.Process.ExePath)
                    throw new InvalidDataException("停止前进程身份发生变化。");
                CaptureProcessIdentity.RequireHostCommand(identity.Process.Pid,planPath);child.Kill();
                if(!child.WaitForExit(5000))throw new TimeoutException("仅本次捕获子进程未退出。");
            }
            return ConfirmReleased(plan,identity,trigger);
        }
        catch(Exception error)
        {
            // A cooperative stop can finish during metadata lookup. Do not turn
            // that verified owner's disappearance into a failed rollback or touch a reused PID.
            if(!CaptureProcessIdentity.Alive(identity.Process))
                try{return ConfirmReleased(plan,identity,trigger);}catch{}
            return new("BLOCKED",trigger,false,false,plan.Mode,"UNVERIFIED",[error.GetType().Name+"/0x"+error.HResult.ToString("X8")]);
        }
    }
    private static CaptureEmergencyResult ConfirmReleased(CaptureProcessPlan plan,CaptureHostIdentity identity,string trigger)
    {
            bool gone=!CaptureProcessIdentity.Alive(identity.Process);
            bool listenerFree=true;
            if(File.Exists(plan.PathOf("host.state.json")))
            {
                var state=JsonSerializer.Deserialize<CaptureHostState>(File.ReadAllBytes(plan.PathOf("host.state.json")))??throw new InvalidDataException();
                if(state.RunId!=plan.RunId||state.Pid!=identity.Process.Pid||state.StartUtcTicks!=identity.Process.StartUtcTicks)throw new InvalidDataException("句柄归属记录漂移。");
                listenerFree=state.ListenerPort==0||!System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(e=>e.Port==state.ListenerPort);
            }
            return new(gone&&listenerFree?"PASS":"BLOCKED",trigger,gone,gone&&listenerFree,plan.Mode,
                plan.Mode=="MOCK"?"MOCK_OWNER_EXITED_NO_NATIVE_HANDLES":"OWNED_PROCESS_EXITED_OS_HANDLE_RELEASE",[]);
    }
    public static async Task<int> Watch(string planPath)
    {
        var plan=CaptureProcessPlan.Load(planPath);
        try
        {
            plan.Validate();var identity=CaptureProcessIdentity.VerifyHost(plan,planPath);
            CaptureProcessIdentity.RequireAlive(identity.Process);CaptureProcessIdentity.RequireHostCommand(identity.Process.Pid,planPath);
            using var pinned=Process.GetProcessById(identity.Process.Pid);_=pinned.Handle;
            if(pinned.StartTime.ToUniversalTime().Ticks!=identity.Process.StartUtcTicks||pinned.MainModule?.FileName!=identity.Process.ExePath)
                throw new InvalidDataException("就绪前捕获所属进程身份漂移。");
            var self=CaptureProcessIdentity.Current();if(self.ExePath!=plan.Recovery!.ExePath||self.Sha256!=plan.Recovery.Sha256)throw new InvalidDataException("止捕程序身份漂移。");
            CaptureProcessPlan.Save(plan.PathOf("guard.ready.json"),CaptureProcessIdentity.Current());
            string trigger="Timeout";
            var clock=Stopwatch.StartNew();var maximum=Math.Max(0,Math.Min(55,(plan.Deadline-DateTimeOffset.UtcNow).TotalSeconds));
            while(DateTimeOffset.UtcNow<plan.Deadline&&clock.Elapsed.TotalSeconds<maximum)
            {
                if(!CaptureProcessIdentity.Alive(plan.Manager)){trigger="ManagerExited";break;}
                if(!CaptureProcessIdentity.Alive(identity.Process)){trigger="CaptureExited";break;}
                if(CaptureProcessIdentity.Hash(planPath)!=identity.PlanSHA256){trigger="ArtifactDrift";break;}
                if(File.Exists(plan.PathOf("stop.request.json"))){trigger="ManualStop";break;}
                await Task.Delay(50);
            }
            var result=await StopVerified(plan,planPath,identity,trigger,immediate:trigger is "Timeout" or "ManagerExited",pinned:pinned);
            if(trigger=="ArtifactDrift")result=result with{Status="BLOCKED",Errors=["ARTIFACT_DRIFT_SELF_CLEANUP_ONLY"]};
            CaptureProcessPlan.Save(plan.PathOf("guard.result.json"),result);
            CaptureWatchTask.RemoveOwn(plan,planPath);return result.Status=="PASS"?0:1;
        }
        catch(Exception error)
        {CaptureProcessPlan.Save(plan.PathOf("guard.result.json"),new CaptureEmergencyResult("BLOCKED","GuardFault",false,false,plan.Mode,"UNVERIFIED",[error.GetType().Name+"/0x"+error.HResult.ToString("X8")]));try{CaptureWatchTask.RemoveOwn(plan,planPath);}catch{}return 1;}
    }
}

/// <summary>Owns only the unique candidate child; test watchdog runs independently of the UI/job lifetime.</summary>
public sealed class IsolatedCaptureController(ComponentIdentity host,ComponentIdentity recovery)
{
    public async Task<(Process Host,Process Guard)> Start(CaptureProcessPlan plan,string planPath)
    {
        plan=plan with{Recovery=recovery};plan.Validate();
        if(plan.Mode=="NATIVE"&&(!plan.OwnerAuthorized||!OwnedRecoveryEngine.IsAdministrator()||!ExistingCaptureDriver.Ready()))throw new UnauthorizedAccessException("真实捕获尚未取得权限/驱动/Owner授权资格。");
        if(plan.Host!=host||CaptureProcessIdentity.Hash(host.ExePath)!=host.Sha256||CaptureProcessIdentity.Hash(recovery.ExePath)!=recovery.Sha256)
            throw new InvalidDataException("捕获或恢复组件身份漂移。");
        System.IO.Directory.CreateDirectory(plan.Directory);
        // Durable create-new guard: duplicate/concurrent starts cannot replace an active RunId's proof or task.
        using(var claim=new FileStream(plan.PathOf("session.lock"),FileMode.CreateNew,FileAccess.Write,FileShare.None))
        {var data=System.Text.Encoding.UTF8.GetBytes(plan.RunId);claim.Write(data);claim.Flush(true);}
        CaptureProcessPlan.Save(planPath,plan);
        Process? child=null,guard=null;
        try
        {
            child=Launch(host.ExePath,"--capture-test-host",planPath);
            var limit=DateTime.UtcNow.AddSeconds(8);
            while(!File.Exists(plan.PathOf("host.identity.json")))
            {if(child.HasExited||DateTime.UtcNow>=limit)throw new IOException("捕获子进程没有身份回执。");await Task.Delay(50);}
            var identity=CaptureProcessIdentity.VerifyHost(plan,planPath);CaptureProcessIdentity.RequireAlive(identity.Process);
            CaptureWatchTask.Start(plan,planPath);
            limit=DateTime.UtcNow.AddSeconds(Math.Min(15,Math.Max(0,(plan.Deadline-DateTimeOffset.UtcNow).TotalSeconds)));
            while(!File.Exists(plan.PathOf("guard.ready.json")))
            {if(DateTime.UtcNow>=limit)throw new IOException("独立止捕没有就绪回执。");await Task.Delay(50);}
            var claim=JsonSerializer.Deserialize<OwnedProcessClaim>(File.ReadAllBytes(plan.PathOf("guard.ready.json")))??throw new InvalidDataException();
            CaptureProcessIdentity.RequireAlive(claim);if(claim.ExePath!=recovery.ExePath||claim.Sha256!=recovery.Sha256)throw new InvalidDataException("止捕进程身份异常。");
            guard=Process.GetProcessById(claim.Pid);
            return(child,guard);
        }
        catch
        {
            if(child is not null&&!child.HasExited){child.Kill();child.WaitForExit(5000);}if(guard is not null&&!guard.HasExited){guard.Kill();guard.WaitForExit(5000);}CaptureWatchTask.RemoveOwn(plan,planPath);throw;
        }
    }
    private static Process Launch(string exe,string option,string plan)
    {var info=new ProcessStartInfo(exe){UseShellExecute=false,CreateNoWindow=true};info.ArgumentList.Add(option);info.ArgumentList.Add(plan);return Process.Start(info)??throw new IOException("候选进程未启动。");}
}

/// <summary>Task Scheduler launch avoids inheriting the UI's KILL_ON_JOB_CLOSE job.</summary>
public static class CaptureWatchTask
{
    private static string Name(CaptureProcessPlan plan)=>"MuseV2-CaptureTest-"+plan.RunId;
    public static void Start(CaptureProcessPlan plan,string planPath)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        if(plan.Mode=="NATIVE"&&(!plan.OwnerAuthorized||!OwnedRecoveryEngine.IsAdministrator()))throw new UnauthorizedAccessException("独立真实止捕要求现有管理员令牌，不自动提权。");
        dynamic service=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;service.Connect();dynamic folder=service.GetFolder("\\");
        try{folder.GetTask(Name(plan));throw new InvalidDataException("拒绝覆盖已有恢复任务。");}
        catch(Exception e)when(e is FileNotFoundException||e is System.Runtime.InteropServices.COMException&&e.HResult==unchecked((int)0x80070002)){}
        dynamic definition=service.NewTask(0);definition.Principal.UserId=System.Security.Principal.WindowsIdentity.GetCurrent().Name;
        definition.Principal.LogonType=3;definition.Principal.RunLevel=plan.Mode=="NATIVE"?1:0;
        definition.Settings.Enabled=true;definition.Settings.ExecutionTimeLimit="PT90S";definition.Settings.DisallowStartIfOnBatteries=false;definition.Settings.StopIfGoingOnBatteries=false;
        dynamic action=definition.Actions.Create(0);action.Path=plan.Recovery!.ExePath;action.WorkingDirectory=Path.GetDirectoryName(plan.Recovery.ExePath);
        action.Arguments="--watch-capture-test \""+Path.GetFullPath(planPath)+"\"";
        dynamic task=folder.RegisterTaskDefinition(Name(plan),definition,2,definition.Principal.UserId,null,3,null);task.Run(null);
    }
    public static void RemoveOwn(CaptureProcessPlan plan,string planPath)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        dynamic service=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;service.Connect();dynamic folder=service.GetFolder("\\");
        try
        {
            dynamic task=folder.GetTask(Name(plan));dynamic action=task.Definition.Actions.Item(1);
            if(!string.Equals((string)action.Path,plan.Recovery!.ExePath,StringComparison.OrdinalIgnoreCase)||
                (string)action.Arguments!="--watch-capture-test \""+Path.GetFullPath(planPath)+"\"")throw new InvalidDataException("任务身份冲突，未删除。");
            folder.DeleteTask(Name(plan),0);
        }
        catch(Exception e)when(e is FileNotFoundException||e is System.Runtime.InteropServices.COMException&&e.HResult==unchecked((int)0x80070002)){}
    }
}

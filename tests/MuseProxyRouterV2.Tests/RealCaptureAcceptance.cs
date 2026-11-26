using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using MuseProxyRouterV2.Core;

static class RealCaptureAcceptance
{
    public static async Task<int> Run(string app,string recovery,string xray,string secret,string evidence,bool shared=false)
    {
        string run=Guid.NewGuid().ToString("N"),dir=Path.Combine(evidence,run),planPath=Path.Combine(dir,"plan.json");
        Directory.CreateDirectory(dir);Process? client=null,host=null,guard=null;CaptureProcessPlan? plan=null;
        string? failure=null;object? direct=null;int? xrayPid=null;
        await using var core=new XrayManager(Identity(xray),secret);
        try
        {
            if(!OwnedRecoveryEngine.IsAdministrator()||!ExistingCaptureDriver.Ready()||!XrayConfiguration.PortFree())throw new InvalidOperationException("ADMIN_DRIVER_PORT_GATE");
            var qualification=Path.Combine(evidence,"recovery-readonly.json");
            using(var probe=Launch(recovery,"--qualify-readonly",qualification)){await probe.WaitForExitAsync();if(probe.ExitCode!=0)throw new InvalidOperationException("RECOVERY_EXECUTION_GATE");}
            using(var q=JsonDocument.Parse(File.ReadAllBytes(qualification)))if(!q.RootElement.GetProperty("Administrator").GetBoolean())throw new InvalidOperationException("RECOVERY_ADMIN_GATE");
            await core.StartAsync();xrayPid=core.OwnedPid;
            // Only obtains the route-selected local IPv4 address; UDP Connect sends no packet.
            var remote=(await Dns.GetHostAddressesAsync("api.ipify.org")).First(x=>x.AddressFamily==AddressFamily.InterNetwork);
            using var route=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);route.Connect(remote,443);
            var local=((IPEndPoint)route.LocalEndPoint!).Address;
            // Require a successful direct control before any capture handle is opened.
            var info=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"curl.exe")){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
            foreach(var argument in new[]{"--noproxy","*","--ipv4","--max-time","8","--silent","--show-error","--fail","--output","NUL","--write-out","%{http_code}","https://www.baidu.com"})info.ArgumentList.Add(argument);
            using(var untracked=Process.Start(info)!)
            {
                var output=untracked.StandardOutput.ReadToEndAsync();var error=untracked.StandardError.ReadToEndAsync();
                await untracked.WaitForExitAsync();string body=(await output).Trim();await error;
                direct=new{Pid=untracked.Id,ExitCode=untracked.ExitCode,HttpStatus=body,ExplicitNoProxy=true,CaptureActive=false};
                CaptureProcessPlan.Save(Path.Combine(evidence,"unmatched-direct.json"),direct);
                if(untracked.ExitCode!=0||body!="200")throw new InvalidOperationException("DIRECT_BASELINE_REQUEST_FAILED");
            }
            int port;using(var reserve=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp)){reserve.ExclusiveAddressUse=true;reserve.Bind(new IPEndPoint(local,0));port=((IPEndPoint)reserve.LocalEndPoint!).Port;}
            plan=new(run,dir,CaptureProcessIdentity.Current(),Identity(app),new(local.ToString(),port,remote.ToString(),443),DateTimeOffset.UtcNow.AddSeconds(55),Mode:"NATIVE",OwnerAuthorized:true,Recovery:Identity(recovery),SharedQueue:shared);
            plan.Validate();CaptureProcessPlan.Save(planPath,plan);
            client=Launch(Environment.ProcessPath!,"--capture-client-bind",planPath);
            await Wait(plan.PathOf("client.reservation.json"),client);
            var reservation=JsonSerializer.Deserialize<CaptureClientReservation>(File.ReadAllBytes(plan.PathOf("client.reservation.json")))!;
            CaptureProcessIdentity.RequireAlive(reservation.Client);
            if(reservation.RunId!=run||reservation.Scope!=plan.Scope||!reservation.Exclusive)throw new InvalidOperationException("EXCLUSIVE_CLIENT_GATE");
            plan=plan with{Client=reservation.Client};
            (host,guard)=await new IsolatedCaptureController(Identity(app),Identity(recovery)).Start(plan,planPath);
            await Wait(plan.PathOf("native-open.json"),host);
            using(var control=Process.Start(info)!)
            {
                var output=control.StandardOutput.ReadToEndAsync();var error=control.StandardError.ReadToEndAsync();
                await control.WaitForExitAsync();string status=(await output).Trim();await error;
                CaptureProcessPlan.Save(plan.PathOf("non-target-direct.json"),new{Pid=control.Id,ExitCode=control.ExitCode,HttpStatus=status,ExplicitNoProxy=true,CaptureActive=true});
                if(control.ExitCode!=0||status!="200")throw new InvalidOperationException("NON_TARGET_DIRECT_FAILED");
            }
            await Wait(plan.PathOf("client.result.json"),client);
            using(var response=JsonDocument.Parse(File.ReadAllBytes(plan.PathOf("client.result.json"))))if(!response.RootElement.GetProperty("Success").GetBoolean())throw new InvalidOperationException("CAPTURED_TLS_REQUEST_FAILED");
        }
        catch(Exception error){failure=error.GetType().Name+"/0x"+error.HResult.ToString("X8")+" "+error.Message;}
        finally
        {
            if(plan is not null)
            {
                // Stop immediately on completion/error; independent deadline remains armed until owner exit is confirmed.
                if(host is not null)CaptureProcessPlan.Save(plan.PathOf("stop.request.json"),new{plan.RunId,Trigger="AcceptanceCompletedOrFailed"});
                if(guard is not null)
                {try{await guard.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));}catch{failure??="INDEPENDENT_STOP_NOT_CONFIRMED";}}
                if(host is not null&&!host.HasExited)
                {var stop=await CaptureEmergencyStop.Stop(planPath,"AcceptanceCleanup");CaptureProcessPlan.Save(plan.PathOf("cleanup-stop.json"),stop);if(stop.Status!="PASS")failure??="CAPTURE_CLEANUP_BLOCKED";}
                CaptureProcessPlan.Save(plan.PathOf("client.stop.json"),new{plan.RunId});
                if(client is not null&&!client.HasExited){client.Kill();await client.WaitForExitAsync();}
                try{CaptureWatchTask.RemoveOwn(plan,planPath);}catch{failure??="TASK_CLEANUP_BLOCKED";}
            }
            await core.StopAsync();
        }
        bool close=false;
        if(File.Exists(Path.Combine(dir,"native-close.json")))using(var receipt=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir,"native-close.json"))))close=receipt.RootElement.GetProperty("CloseAcknowledged").ValueKind==JsonValueKind.True&&receipt.RootElement.GetProperty("Handles").GetInt32()==0;
        CaptureProcessPlan.Save(Path.Combine(evidence,"acceptance.json"),new{Status=failure is null&&close?"PASS":"BLOCKED",RunId=run,Session=dir,XrayPid=xrayPid,Error=failure,NativeCloseAcknowledged=close,HostExited=host is null||host.HasExited,GuardExited=guard is null||guard.HasExited,ClientExited=client is null||client.HasExited,XrayStopped=core.OwnedPid is null,Port20808Released=XrayConfiguration.PortFree(),TunOpened=false,DriverInstalled=false,DriverReloaded=false});
        host?.Dispose();guard?.Dispose();client?.Dispose();return failure is null&&close?0:1;
    }
    static ComponentIdentity Identity(string path)=>new(Path.GetFullPath(path),CaptureProcessIdentity.Hash(path));
    static Process Launch(string executable,string option,string path){var p=new ProcessStartInfo(executable){UseShellExecute=false};p.ArgumentList.Add(option);p.ArgumentList.Add(path);return Process.Start(p)!;}
    static async Task Wait(string path,Process actor){var until=DateTime.UtcNow.AddSeconds(20);while(!File.Exists(path)){if(actor.HasExited||DateTime.UtcNow>=until)throw new IOException("Expected test receipt absent: "+Path.GetFileName(path));await Task.Delay(50);}}
}

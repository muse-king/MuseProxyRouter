using System.Diagnostics;
using System.Text.Json;
using System.Security.Cryptography;
using MuseProxyRouterV2.Core;

static class RecoveryTests
{
    public static async Task<int> VerifyLocalAsync(string xrayExe,string singExe,string report)
    {
        string folder=Path.Combine(Path.GetDirectoryName(report)!,"recovery-native-fixture");Directory.CreateDirectory(folder);
        ComponentIdentity Identity(string path)=>new(Path.GetFullPath(path),Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))));
        bool started=false,conflict=false,exitDetected=false,restarted=false,singFailed=false,cleaned=false,cancelled=false;
        string? error=null;
        await using var manager=new XrayManager(Identity(xrayExe),Path.Combine(Path.GetDirectoryName(report)!,"private","gateway.dpapi"));
        try
        {
            await manager.StartAsync();started=manager.State==CoreState.LocalReady;
            await using(var second=new XrayManager(Identity(xrayExe),"unused"))
            {try{await second.StartAsync();}catch(IOException){conflict=true;}await second.StopAsync();}
            int ownPid=manager.OwnedPid!.Value;
            using(var own=Process.GetProcessById(ownPid)){own.Kill();await own.WaitForExitAsync();}
            exitDetected=manager.State==CoreState.Faulted;
            restarted=await manager.TryRescueOnceAsync(LocalProxyHealth.CheckAsync);
            await Task.WhenAll(Enumerable.Range(0,8).Select(_=>manager.StopAsync()));
            using(var c=new CancellationTokenSource()){c.Cancel();try{await manager.StartAsync(c.Token);}catch(OperationCanceledException){cancelled=true;}}
            var sing=new SingBoxProvider(Identity(singExe),folder);
            try{await sing.StartAsync("{\"inbounds\":[{\"type\":\"invalid-fixture\"}]}",default);}catch(IOException){singFailed=true;}
            await sing.StopAsync(default);cleaned=!sing.IsAlive&&Directory.GetFiles(folder,"routing-*.json").Length==0;
        }
        catch(Exception e){error=e.GetType().Name+"/0x"+e.HResult.ToString("X8");}
        finally{await manager.StopAsync();}
        var result=new{XrayLocalStart=started,PortConflictRejected=conflict,UnexpectedExitDetected=exitDetected,XraySelfHealWithActualProxyHealth=restarted,CancelledStart=cancelled,SingBoxInvalidConfigRejected=singFailed,SingBoxFilesCleaned=cleaned,OwnedXrayStopped=manager.State==CoreState.Stopped,PortReleased=XrayConfiguration.PortFree(),Error=error,TunStarted=false,UpstreamRequestSent=true};
        File.WriteAllText(report,JsonSerializer.Serialize(result,new JsonSerializerOptions{WriteIndented=true}));
        return error is null&&started&&conflict&&exitDetected&&restarted&&cancelled&&singFailed&&cleaned&&XrayConfiguration.PortFree()?0:1;
    }
    public static async Task<int> OwnerFixture(string receipt,bool crash)
    {
        ManagedProcessLifetime.EnsureOwnerJob();
        var info=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false};info.ArgumentList.Add("--lifetime-child");
        using var child=Process.Start(info)!;
        File.WriteAllText(receipt,JsonSerializer.Serialize(new{Owner=Environment.ProcessId,Child=child.Id}));
        await Task.Delay(200);
        if(crash)Process.GetCurrentProcess().Kill(); // this fixture only; no finally and no network
        return 0;
    }
    public static void Run(Action<string,Action> test,Action<bool> check,string root)
    {
        foreach(bool crash in new[]{false,true})test(crash?"native manager forced exit kills child":"native normal manager exit kills child",()=>
        {
            var receipt=Path.Combine(root,"owner-"+crash+".json");
            var si=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false};si.ArgumentList.Add(crash?"--owner-crash":"--owner-exit");si.ArgumentList.Add(receipt);
            using var parent=Process.Start(si)!;
            if(!parent.WaitForExit(7000)){parent.Kill();throw new InvalidOperationException("Fixture owner timed out");}
            using var d=JsonDocument.Parse(File.ReadAllText(receipt));int id=d.RootElement.GetProperty("Child").GetInt32();
            bool gone;try{using var child=Process.GetProcessById(id);gone=child.WaitForExit(3000);}catch(ArgumentException){gone=true;}
            check(gone);
        });
        test("persistent error metadata redacts Message",()=>{var file=Path.Combine(root,"events.jsonl");var log=new RecoveryEvidence(file);log.Record("fixture","Start","Faulted",new IOException("secret-placeholder"));var text=File.ReadAllText(file);check(text.Contains("IOException")&&!text.Contains("secret-placeholder")&&!log.WriteFailed);});
        test("logging failure does not propagate",()=>{var file=Path.Combine(root,"cannot-write");Directory.CreateDirectory(file);var log=new RecoveryEvidence(file);log.Record("fixture","Stop","Faulted",new IOException());check(log.WriteFailed);});
        test("bounded evidence rotation",()=>{var file=Path.Combine(root,"rotate.jsonl");File.WriteAllText(file,new string('x',256*1024));var log=new RecoveryEvidence(file);log.Record("fixture","Stop","Stopped");check(File.Exists(file+".1")&&new FileInfo(file).Length<1024);});
        var permission=new RoutingPermission(true,true,true,true);var config=Configuration.Default();config.Enabled=true;
        test("Xray start failure never starts TUN",()=>{var core=new FakeCore{FailStart=true};var provider=new FakeProvider();var session=new IntegratedSession(core,provider);try{session.StartRoutingAsync(config,permission).GetAwaiter().GetResult();}catch(IOException){}check(provider.Starts==0&&core.State==CoreState.Faulted);});
        test("sing-box failure reverses own startup",()=>{var core=new FakeCore();var provider=new FakeProvider{FailStart=true};var session=new IntegratedSession(core,provider);try{session.StartRoutingAsync(config,permission).GetAwaiter().GetResult();}catch(IOException){}check(provider.Stops==1&&core.Stops==1&&core.State==CoreState.Stopped);});
        test("rollback failure keeps transport and preserves both errors",()=>{var core=new FakeCore();var provider=new FakeProvider{FailStart=true,FailStop=true};var session=new IntegratedSession(core,provider);bool both=false;try{session.StartRoutingAsync(config,permission).GetAwaiter().GetResult();}catch(AggregateException error){both=error.InnerExceptions.Count==2;}check(both&&core.Stops==0&&session.Routing.Snapshot.State==RoutingState.RecoveryRequired);});
        test("manual cleanup retry after rollback failure",()=>{var core=new FakeCore();var provider=new FakeProvider{FailStart=true,FailStop=true};var session=new IntegratedSession(core,provider);try{session.StartRoutingAsync(config,permission).GetAwaiter().GetResult();}catch(AggregateException){}provider.FailStop=false;session.StopAsync().GetAwaiter().GetResult();check(core.State==CoreState.Stopped&&session.Routing.Snapshot.State==RoutingState.Stopped);});
        test("concurrent duplicate stops serialized",()=>{var core=new FakeCore();var provider=new FakeProvider();var session=new IntegratedSession(core,provider);session.StartRoutingAsync(config,permission).GetAwaiter().GetResult();Task.WhenAll(Enumerable.Range(0,10).Select(_=>session.StopAsync())).GetAwaiter().GetResult();check(provider.Stops==1&&session.Routing.Snapshot.State==RoutingState.Stopped);});
        test("upstream unavailable model does not claim public readiness",()=>{var core=new FakeCore{FailStart=true};var session=new IntegratedSession(core,new FakeProvider());try{session.StartRoutingAsync(config,permission).GetAwaiter().GetResult();}catch(IOException){}check(session.Routing.Snapshot.State!=RoutingState.ActiveUnverified);});
        test("sing-box invalid executable leaves no candidate config",()=>{var folder=Path.Combine(root,"bad-core");var provider=new SingBoxProvider(new(Path.Combine(root,"missing.exe"),"invalid"),folder);try{provider.StartAsync("{}",default).GetAwaiter().GetResult();}catch(FileNotFoundException){}check(!provider.IsAlive&&(!Directory.Exists(folder)||Directory.GetFiles(folder,"routing-*.json").Length==0));});
    }
    private sealed class FakeCore:IXrayCore
    {
        public bool FailStart;public int Stops;public CoreState State{get;private set;}
        public Task StartAsync(CancellationToken token=default){if(FailStart){State=CoreState.Faulted;throw new IOException("fixture unavailable");}State=CoreState.LocalReady;return Task.CompletedTask;}
        public Task StopAsync(){Stops++;State=CoreState.Stopped;return Task.CompletedTask;}
    }
    private sealed class FakeProvider:IRoutingProvider
    {
        public bool FailStart,FailStop;public int Starts,Stops;
        public Task StartAsync(string json,CancellationToken token){Starts++;if(FailStart)throw new IOException("fixture start");return Task.CompletedTask;}
        public Task StopAsync(CancellationToken token){Stops++;if(FailStop)throw new IOException("fixture rollback");return Task.CompletedTask;}
    }
}

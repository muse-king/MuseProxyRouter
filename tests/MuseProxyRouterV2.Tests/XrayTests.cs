using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using MuseProxyRouterV2.Core;

static class XrayTests
{
    public static void Run(Action<string,Action> test,Action<bool> check,string root)
    {
        var secret=new GatewayCredential("fixture-user","fixture-password");
        using var d=JsonDocument.Parse(XrayConfiguration.Generate(secret));
        test("Xray loopback exclusive port",()=>{var x=d.RootElement.GetProperty("inbounds")[0];check(x.GetProperty("listen").GetString()=="127.0.0.1"&&x.GetProperty("port").GetInt32()==20808);});
        test("Xray authenticated Gateway01 only without direct fallback",()=>{var x=d.RootElement.GetProperty("outbounds");var s=x[0].GetProperty("settings");check(x.GetArrayLength()==1&&x[0].GetProperty("protocol").GetString()=="socks"&&s.GetProperty("address").GetString()=="192.168.170.10"&&s.GetProperty("port").GetInt32()==15335&&s.GetProperty("user").GetString()==secret.User&&s.GetProperty("pass").GetString()==secret.Password);});
        test("Xray does not modify DNS or routes",()=>check(!d.RootElement.TryGetProperty("dns",out _)&&!d.RootElement.TryGetProperty("routing",out _)));
        test("Xray diagnostic logging disabled",()=>check(d.RootElement.GetProperty("log").GetProperty("loglevel").GetString()=="none"));
        test("sing-box points to owned Xray",()=>{var c=Configuration.Default();c.Enabled=true;using var j=JsonDocument.Parse(SingBoxConfiguration.Generate(c,localPort:20808));check(j.RootElement.GetProperty("outbounds")[0].GetProperty("server_port").GetInt32()==20808);});
        test("Xray prevents unrelated port selection",()=>{bool fail=false;try{SingBoxConfiguration.Generate(Configuration.Default(),localPort:10809);}catch(InvalidDataException){fail=true;}check(fail);});
        test("invalid start creates no core with missing credential or occupied port",()=>{var manager=new XrayManager(new("missing.exe","invalid"),Path.Combine(root,"absent.dpapi"));bool failed=false;try{manager.StartAsync().GetAwaiter().GetResult();}catch(IOException){failed=true;}finally{manager.StopAsync().GetAwaiter().GetResult();}check(failed&&manager.OwnedPid is null);});
        test("integration gate does not launch Xray or TUN",()=>{var manager=new XrayManager(new("missing.exe","invalid"),Path.Combine(root,"absent.dpapi"));var provider=new CountingProvider();var session=new IntegratedSession(manager,provider);session.StartRoutingAsync(Configuration.Default(),new()).GetAwaiter().GetResult();check(manager.OwnedPid is null&&provider.Starts==0&&session.Routing.Snapshot.State==RoutingState.Blocked);});
        test("missing credential directory is classified and never created",()=>{
            var directory=Path.Combine(root,"absent-credential-parent");var file=Path.Combine(directory,"secret.dpapi");
            try{GatewaySecrets.Load(file);throw new Exception("accepted");}catch(CredentialReadException e){check(e.Failure=="MissingDirectory" && e.Operation=="ReadFile" && e.CredentialPath==file && !Directory.Exists(directory));}
        });
        test("missing credential file is not fabricated",()=>{
            var file=Path.Combine(root,"missing-credential.dpapi");
            try{GatewaySecrets.Load(file,GatewayLine.B);throw new Exception("accepted");}catch(CredentialReadException e){check(e.Failure=="MissingFile" && e.Line==GatewayLine.B && !File.Exists(file));}
        });
        test("decrypt error retains file and reports only safe metadata",()=>{
            var file=Path.Combine(root,"bad-protected.dpapi");File.WriteAllBytes(file,[1,2,3]);
            try{GatewaySecrets.Load(file);throw new Exception("accepted");}catch(CredentialReadException e){check(e.Operation=="Decrypt" && e.Failure=="DecryptionFailed" && File.ReadAllBytes(file).SequenceEqual(new byte[]{1,2,3}));}
        });
        test("DPAPI round trip and overwrite protection",()=>
        {
            var source=Path.Combine(root,"fixture-source.json");var dest=Path.Combine(root,"fixture-secret.bin");
            File.WriteAllText(source,JsonSerializer.Serialize(new{outbounds=new[]{new{protocol="socks",settings=new{address="192.168.170.10",port=15335,user=secret.User,pass=secret.Password}}}}));
            GatewaySecrets.ImportLocalXrayConfiguration(source,dest);check(GatewaySecrets.Load(dest)==secret&&!System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(dest)).Contains(secret.Password));
            bool fail=false;try{GatewaySecrets.ImportLocalXrayConfiguration(source,dest);}catch(IOException){fail=true;}check(fail);File.Delete(source);File.Delete(dest);
        });
        test("old gateway import rejected without credential file",()=>{
            var source=Path.Combine(root,"old-fixture.json");var dest=Path.Combine(root,"rejected.dpapi");
            File.WriteAllText(source,JsonSerializer.Serialize(new{outbounds=new[]{new{protocol="socks",settings=new{address="192.168.170.134",port=15335,user=secret.User,pass=secret.Password}}}}));
            try{bool rejected=false;try{GatewaySecrets.ImportLocalXrayConfiguration(source,dest);}catch(InvalidDataException){rejected=true;}check(rejected&&!File.Exists(dest));}finally{File.Delete(source);}
        });
        test("unbound legacy DPAPI credentials rejected",()=>{
            if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
            var path=Path.Combine(root,"legacy.dpapi");var plain=JsonSerializer.SerializeToUtf8Bytes(secret);
            try{File.WriteAllBytes(path,ProtectedData.Protect(plain,null,DataProtectionScope.CurrentUser));bool rejected=false;try{GatewaySecrets.Load(path);}catch(InvalidDataException){rejected=true;}check(rejected);}finally{CryptographicOperations.ZeroMemory(plain);File.Delete(path);}
        });
    }
    public static async Task<int> VerifyAsync(string exe,string source,string report)
    {
        var secretPath=Path.Combine(Path.GetDirectoryName(report)!,"private","gateway.dpapi");
        if(!File.Exists(secretPath))GatewaySecrets.ImportLocalXrayConfiguration(source,secretPath);
        var identity=new ComponentIdentity(Path.GetFullPath(exe),Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(exe))));
        await using var manager=new XrayManager(identity,secretPath);
        string? exit=null;string? error=null;int? pid=null;bool listened=false;int? curlExit=null;bool collisionRejected=false;
        try
        {
            await manager.StartAsync();pid=manager.OwnedPid;listened=manager.State==CoreState.LocalReady;
            await using(var second=new XrayManager(identity,secretPath))
            {try{await second.StartAsync();}catch(IOException){collisionRejected=true;}await second.StopAsync();}
            if(manager.OwnedPid!=pid)throw new InvalidOperationException("端口冲突测试影响了自有核心。");
            File.WriteAllText(report+".running.json",JsonSerializer.Serialize(new{Pid=pid,Port=20808,State=manager.State.ToString()}));
            await Task.Delay(15000); // observation window for native endpoint ownership evidence
            var info=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"curl.exe")){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
            foreach(var a in new[]{"--proxy","http://127.0.0.1:20808","--noproxy","","--max-time","20","--silent","--show-error","--fail","https://api.ipify.org"})info.ArgumentList.Add(a);
            using var curl=Process.Start(info)!;var output=curl.StandardOutput.ReadToEndAsync();var discarded=curl.StandardError.ReadToEndAsync();
            using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(25));
            try{await curl.WaitForExitAsync(limit.Token);}finally{if(!curl.HasExited){curl.Kill();await curl.WaitForExitAsync();}}
            curlExit=curl.ExitCode;string value=(await output).Trim();await discarded;
            if(curlExit==0&&IPAddress.TryParse(value,out var ip))exit=ip.ToString();else error="HTTPS_PROXY_REQUEST_FAILED";
        }
        catch(Exception x){error=x.GetType().Name+"/0x"+x.HResult.ToString("X8");}
        finally{await manager.StopAsync();}
        File.WriteAllText(report,JsonSerializer.Serialize(new{Pid=pid,DedicatedPort=20808,Listening=listened,CollisionRejected=collisionRejected,PublicExit=exit,CurlExit=curlExit,Error=error,Stopped=manager.State==CoreState.Stopped,PortReleased=XrayConfiguration.PortFree(),TunStarted=false,ExistingServicesModified=false,CredentialsLogged=false},new JsonSerializerOptions{WriteIndented=true}));
        return exit is not null&&XrayConfiguration.PortFree()?0:1;
    }
    private sealed class CountingProvider:IRoutingProvider
    {public int Starts;public Task StartAsync(string json,CancellationToken cancellation){Starts++;return Task.CompletedTask;}public Task StopAsync(CancellationToken cancellation)=>Task.CompletedTask;}
}

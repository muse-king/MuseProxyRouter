using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

internal static class GatewayIsolatedNetwork
{
    public static async Task<int> Run(string runtimeFile,string output)
    {
        var settings=XrayRuntimeSettings.Load(runtimeFile);
        if(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(settings.ExePath)))!=settings.Sha256)throw new InvalidDataException("Xray hash mismatch");
        var root=Path.Combine(Path.GetDirectoryName(Path.GetFullPath(output))!,"isolated-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        var used=new HashSet<int>();int Port(){for(int i=0;i<128;i++){var l=new TcpListener(IPAddress.Loopback,0);l.Start();int p=((IPEndPoint)l.LocalEndpoint).Port;l.Stop();if(used.Add(p))return p;}throw new IOException("Ports");}
        var aPort=Port();var bPort=Port();var legacyPort=Port();
        var aSecret=new GatewayCredential("a-fixture",Guid.NewGuid().ToString("N"));var bSecret=new GatewayCredential("b-fixture",Guid.NewGuid().ToString("N"));
        async Task<Process> StartGateway(int port,GatewayCredential secret)
        {
            // Official Xray SOCKS inbound; loopback only, random per-run accounts, no protocol reimplementation.
            var json=JsonSerializer.Serialize(new{log=new{loglevel="none"},inbounds=new[]{new{listen="127.0.0.1",port,protocol="socks",settings=new{auth="password",accounts=new[]{new{user=secret.User,pass=secret.Password}},udp=false}}},outbounds=new[]{new{protocol="freedom",settings=new{}}}});
            ManagedProcessLifetime.EnsureOwnerJob();var psi=new ProcessStartInfo(settings.ExePath){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};psi.ArgumentList.Add("run");psi.ArgumentList.Add("-config");psi.ArgumentList.Add("stdin:");
            var p=Process.Start(psi)??throw new IOException("Fixture start");p.OutputDataReceived+=(_,_)=>{};p.ErrorDataReceived+=(_,_)=>{};p.BeginOutputReadLine();p.BeginErrorReadLine();await p.StandardInput.WriteAsync(json);p.StandardInput.Close();
            try{for(int i=0;i<60;i++){if(p.HasExited)throw new IOException("Fixture exited");try{using var c=new TcpClient();await c.ConnectAsync(IPAddress.Loopback,port);return p;}catch(SocketException){await Task.Delay(50);}}throw new TimeoutException("Fixture listen");}
            catch{if(!p.HasExited)p.Kill();p.Dispose();throw;}
        }
        async Task Stop(Process? p){if(p is null)return;if(!p.HasExited){p.Kill();await p.WaitForExitAsync();}p.Dispose();}
        using var key=RSA.Create(2048);var request=new CertificateRequest("CN=localhost",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);using var ephemeral=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddMinutes(30));
        var fixturePfx=ephemeral.Export(X509ContentType.Pfx);using var cert=new X509Certificate2(fixturePfx,(string?)null,X509KeyStorageFlags.UserKeySet);CryptographicOperations.ZeroMemory(fixturePfx);
        var target=new TcpListener(IPAddress.Loopback,0);target.Start();int targetPort=((IPEndPoint)target.LocalEndpoint).Port;int requests=0;using var cancel=new CancellationTokenSource();
        var serving=Task.Run(async()=>{while(!cancel.IsCancellationRequested){TcpClient c;try{c=await target.AcceptTcpClientAsync(cancel.Token);}catch(OperationCanceledException){break;}catch(SocketException){break;}
            _=Task.Run(async()=>{using(c)try{using var stream=new SslStream(c.GetStream());await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificate=cert},cancel.Token);var b=new byte[4096];var n=await stream.ReadAsync(b,cancel.Token);if(n>0){Interlocked.Increment(ref requests);await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfixture-200"),cancel.Token);}}catch(Exception e)when(e is IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException){Console.WriteLine("Fixture TLS: "+e.GetType().Name+" "+e.Message);}});
        }});
        var catalog=new GatewayCatalog{NextId=6,Gateways=[ConfiguredGatewaySecrets.SaveNew(3,"Custom north","127.0.0.1",aPort,aSecret,Path.Combine(root,"vault")),ConfiguredGatewaySecrets.SaveNew(4,"Custom south","127.0.0.1",bPort,bSecret,Path.Combine(root,"vault")),ConfiguredGatewaySecrets.SaveNew(5,"Wrong auth","127.0.0.1",aPort,bSecret,Path.Combine(root,"vault"))]};
        var plan=GatewayRuntimePlan.Create(catalog,new C.RouterConfig{Rules=[]},legacyPort,Port);
        await using var core=new XrayManager(new(settings.ExePath,settings.Sha256),"",null,legacyPort,plan);
        async Task<bool> Request(int id)
        {
            using var handler=new HttpClientHandler{Proxy=new WebProxy($"http://127.0.0.1:{plan.Lines.Single(l=>l.Entry.Id==id).LocalPort}"),UseProxy=true,AllowAutoRedirect=false,ServerCertificateCustomValidationCallback=(_,c,_,_)=>c is not null&&c.GetCertHashString()==cert.GetCertHashString()};
            using var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(4)};
            try{using var result=await http.GetAsync($"https://127.0.0.1:{targetPort}/");return result.StatusCode==HttpStatusCode.OK&&await result.Content.ReadAsStringAsync()=="fixture-200";}catch(Exception e)when(e is HttpRequestException or OperationCanceledException){Console.WriteLine($"Fixture request {id}: {e.GetType().Name}; inner={e.InnerException?.GetType().Name}; {e.Message}");return false;}
        }
        Process? a=null,b=null;var rows=new List<object>();int failed=0;string? error=null;
        void Check(string name,bool pass){rows.Add(new{Name=name,Status=pass?"PASS":"FAIL"});if(!pass)failed++;}
        try{
            a=await StartGateway(aPort,aSecret);b=await StartGateway(bPort,bSecret);await core.StartAsync();
            Check("custom 3 authenticated HTTPS 200",await Request(3));Check("custom 4 authenticated HTTPS 200",await Request(4));
            var before=requests;Check("wrong credentials cannot reach target",!await Request(5)&&requests==before);
            await Stop(a);a=null;before=requests;Check("A unavailable no DIRECT",!await Request(3)&&requests==before);Check("B remains usable",await Request(4));
            a=await StartGateway(aPort,aSecret);await Stop(b);b=null;before=requests;Check("B unavailable no DIRECT",!await Request(4)&&requests==before);Check("A remains usable",await Request(3));
            await core.StopAsync();Check("owned local ports released",plan.Ports.All(DualLineRouting.PortFree));
            // Original direct path is explicitly separate and remains usable after candidate stop.
            using var direct=new TcpClient();await direct.ConnectAsync(IPAddress.Loopback,targetPort);Check("non-target local path preserved",direct.Connected);
        }catch(Exception e){error=e.GetType().Name;failed++;}
        finally{await core.StopAsync();await Stop(a);await Stop(b);cancel.Cancel();target.Stop();await serving;}
        File.WriteAllText(output,JsonSerializer.Serialize(new{Status=failed==0?"PASS":"FAIL",Passed=rows.Count-rows.Count(r=>JsonSerializer.Serialize(r).Contains("FAIL")),Total=rows.Count,Error=error,Tests=rows,Scope="Real loopback TCP/TLS via two authenticated Xray SOCKS gateways; not public exit or WinDivert acceptance",CaptureOpened=false,ProductionModified=false},new JsonSerializerOptions{WriteIndented=true}));
        Console.WriteLine($"Isolated dual TCP/TLS: {rows.Count} checks, {failed} failures");return failed==0?0:1;
    }
}

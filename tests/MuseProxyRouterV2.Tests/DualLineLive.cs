using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

static class DualLineLive
{
    public static async Task<int> Run(string exe,string report,string targetHost="api.ipify.org")
    {
        if(targetHost is not ("api.ipify.org" or "checkip.amazonaws.com"))throw new ArgumentException("Unsupported evidence endpoint");
        var rows=new List<object>();Process? child=null;string? failure=null;bool pass=false;
        var reserved=new TcpListener(IPAddress.Loopback,0);reserved.Start();int legacyPort=((IPEndPoint)reserved.LocalEndpoint).Port;reserved.Stop();
        var dead=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);dead.Bind(new IPEndPoint(IPAddress.Loopback,0));int deadPort=((IPEndPoint)dead.LocalEndPoint!).Port;
        try{
            if(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(exe)))!="ACCBC95197799903338D59796DFF54F79E854CEA6CFC87BE9C9949211F9A96E6")throw new InvalidDataException("XRAY_IDENTITY");
            if(!DualLineRouting.PortFree(20818)||!DualLineRouting.PortFree(20819))throw new IOException("TEST_PORT_OCCUPIED");
            var credentials=JsonSerializer.Deserialize<GatewayCredential[]>(await Console.In.ReadToEndAsync())!;
            if(credentials.Length!=2)throw new InvalidDataException("INPUT_COUNT");
            var target=(await Dns.GetHostAddressesAsync(targetHost)).First(x=>x.AddressFamily==AddressFamily.InterNetwork);
            var cfg=new C.RouterConfig{Rules=[new(){ProcessName="fixture-a.exe",Line=GatewayLine.A},new(){ProcessName="fixture-b.exe",Line=GatewayLine.B}]};
            var selector=new C.RuleEngine(cfg);
            foreach(var scenario in new[]{"Both","AUnavailable","BUnavailable","AWrongPassword","BWrongPassword"}){
                var node=JsonNode.Parse(DualLineRouting.Generate(credentials[0],credentials[1]))!;
                node["inbounds"]![0]!["port"]=legacyPort; // Never bind production 20808.
                int index=scenario.StartsWith("A")?1:2;
                if(scenario.EndsWith("Unavailable")){node["outbounds"]![index]!["settings"]!["address"]="127.0.0.1";node["outbounds"]![index]!["settings"]!["port"]=deadPort;}
                if(scenario.EndsWith("WrongPassword"))node["outbounds"]![index]!["settings"]!["pass"]=Guid.NewGuid().ToString("N");
                var start=new ProcessStartInfo(exe){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
                foreach(var arg in new[]{"run","-config","stdin:"})start.ArgumentList.Add(arg);
                child=Process.Start(start)!;var stdout=child.StandardOutput.ReadToEndAsync();var stderr=child.StandardError.ReadToEndAsync();
                await child.StandardInput.WriteAsync(node.ToJsonString());child.StandardInput.Close();
                for(int i=0;i<80&&DualLineRouting.PortFree(20818);i++){if(child.HasExited)throw new IOException("XRAY_EXIT");await Task.Delay(100);}
                if(DualLineRouting.PortFree(20818)||DualLineRouting.PortFree(20819))throw new IOException("LISTEN_FAILED");
                string? a=null,b=null;string? ae=null,be=null;
                foreach(var name in new[]{"fixture-a.exe","fixture-b.exe"}){
                    var decision=selector.Match(name,null);string? exit=null,error=null;string stage="CONNECT";
                    try{
                        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(15));
                        using var handler=new SocketsHttpHandler{UseProxy=false,AllowAutoRedirect=false,
                            ConnectCallback=async(_,token)=>{
                                var tcp=await C.ConnectTunnel.OpenAsync(cfg,new(target,443),_=>{},token,policy:decision.FailurePolicy,line:decision.Line);
                                return tcp.GetStream();
                            }};
                        using var http=new HttpClient(handler);stage="HTTPS";
                        using var response=await http.GetAsync("https://"+targetHost,timeout.Token);response.EnsureSuccessStatusCode();
                        var body=await response.Content.ReadAsStringAsync(timeout.Token);
                        if(!IPAddress.TryParse(body.Trim(),out var ip))throw new IOException("HTTPS_RESPONSE");exit=ip.ToString();
                    }catch(Exception e){error=stage+":"+e.GetType().Name+":"+e.HResult;}
                    if(decision.Line==GatewayLine.A){a=exit;ae=error;}else{b=exit;be=error;}
                }
                bool ok=(a is not null)==(!scenario.StartsWith("A"))&&(b is not null)==(!scenario.StartsWith("B")||scenario=="Both");
                if(scenario=="Both")ok=a is not null&&b is not null&&a!=b;
                rows.Add(new{Scenario=scenario,ExitA=a,ExitB=b,ErrorA=ae,ErrorB=be,Pass=ok});
                child.Kill();await child.WaitForExitAsync();child.Dispose();child=null;
                if(!ok)throw new IOException("LIVE_SCENARIO_FAILED");
            }
            pass=true;
        }catch(Exception e){failure=e.GetType().Name;}
        finally{if(child is not null){if(!child.HasExited){child.Kill();await child.WaitForExitAsync();}child.Dispose();}dead.Dispose();}
        await File.WriteAllTextAsync(report,JsonSerializer.Serialize(new{Pass=pass,TargetHost=targetHost,Error=failure,Tests=rows,Capture=false,ProcessSelection="Real RuleEngine decisions, not live PID capture",Cleanup=DualLineRouting.PortFree(20818)&&DualLineRouting.PortFree(20819)},new JsonSerializerOptions{WriteIndented=true}));
        Console.WriteLine(pass?"DUAL_LIVE_PASS":"DUAL_LIVE_BLOCKED");return pass?0:1;
    }
}

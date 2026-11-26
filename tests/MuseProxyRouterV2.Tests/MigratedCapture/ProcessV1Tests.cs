using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using MuseProxyRouterV2.Core.Capture;

internal static class ProcessV1Tests
{
    public static async Task<(int Passed, int Total)> RunAsync(bool network)
    {
        int passed = 0, total = 0;
        void Check(bool value) { if (!value) throw new InvalidOperationException("Assertion failed"); }
        async Task Test(string name, Func<Task> test)
        {
            total++; try { await test(); passed++; Console.WriteLine("PASS v1 " + name); }
            catch (Exception ex) { Console.WriteLine("FAIL v1 " + name + ": " + ex.Message); }
        }
        Task Sync(Action action) { action(); return Task.CompletedTask; }
        var legacy = JsonSerializer.Deserialize<RouterConfig>("""{"Version":1,"Rules":[{"Process":"curl.exe","Action":0,"TargetHost":"only.example","TargetPort":"443","Protocol":"TCP"}]}""")!;
        await Test("canonical model uses only four rule fields", () => Sync(() => { using var json=JsonDocument.Parse(JsonSerializer.Serialize(new ProcessRule { ProcessName="curl.exe" })); Check(json.RootElement.EnumerateObject().Count()==4); Check(json.RootElement.GetProperty("ProcessName").GetString()=="curl.exe"); }));
        await Test("legacy domain ignored immediately", () => Sync(() => Check(new RuleEngine(legacy).Match("curl.exe", null).Action == RouteAction.PROXY)));
        await Test("legacy fields preserved in JSON", () => Sync(() => Check(JsonSerializer.Serialize(legacy).Contains("only.example"))));
        await Test("unknown advanced values cannot block v1", () => Sync(() => { var c = JsonSerializer.Deserialize<RouterConfig>("""{"Rules":[{"Process":"curl.exe","TargetHost":null,"TargetPort":"invalid","Protocol":"UDP"}]}""")!; c.Validate(); Check(new RuleEngine(c).Match("curl.exe", null).Action == RouteAction.PROXY); }));
        await Test("log has no domain or SNI", () => Sync(() => Check(!new ConnectionLog(DateTimeOffset.Now,"curl.exe",1,"1.2.3.4",443,"test","PROXY","CONNECTED",false).ToString().Contains("domain"))));
        await Test("full path overrides name regardless of list order", () => Sync(() => { var c = new RouterConfig { Rules = [new() { Process="curl.exe" },new() {Process="curl.exe",Path=@"C:\BBB222\curl.exe",Action=RouteAction.DIRECT}] }; var engine = new RuleEngine(c); Check(engine.Match("curl.exe",@"C:\BBB222\curl.exe").Action==RouteAction.DIRECT); Check(engine.Match("curl.exe",@"C:\AAA111\curl.exe").Action==RouteAction.PROXY); }));
        await Test("legacy config save backup preserves original", async () =>
        {
            var folder=Path.Combine(Path.GetTempPath(),"MuseV1Config-"+Guid.NewGuid().ToString("N")); Directory.CreateDirectory(folder);
            var file=Path.Combine(folder,"config.json"); var original=JsonSerializer.Serialize(legacy); await File.WriteAllTextAsync(file,original);
            var store=new ConfigStore(file); var loaded=store.Load(); Check(store.RecoveryMessage?.Contains("process-only")==true); await store.SaveAsync(loaded); Check(await File.ReadAllTextAsync(file+".bak")==original); Check((await File.ReadAllTextAsync(file)).Contains("only.example"));
        });
        await Test("old per-host duplicate migration first entry wins", async () =>
        {
            var file=Path.Combine(Path.GetTempPath(),"MuseV1Duplicate-"+Guid.NewGuid().ToString("N")+".json");
            await File.WriteAllTextAsync(file,"""{"Version":1,"ProxyHost":"192.168.170.134","ProxyPort":15236,"FailOpen":true,"Rules":[{"Process":"curl.exe","Action":1,"TargetHost":"first.example"},{"Process":"curl.exe","Action":0,"TargetHost":"second.example"}]}""");
            var config=new ConfigStore(file).Load(); Check(config.Rules.Count==1); Check(new RuleEngine(config).Match("curl.exe",null).Action==RouteAction.DIRECT);
        });
        await Test("decision latency without SNI or DNS", () => Sync(() =>
        {
            var engine=new RuleEngine(legacy); for(int i=0;i<1000;i++) engine.Match("curl.exe",null);
            var samples=new double[10000]; for(int i=0;i<samples.Length;i++) {var before=Stopwatch.GetTimestamp(); engine.Match("curl.exe",null); samples[i]=Stopwatch.GetElapsedTime(before).TotalMicroseconds;}
            Array.Sort(samples); Console.WriteLine($"DECISION_AFTER_PROCESS_IDENTITY mean_us={samples.Average():F3} p95_us={samples[9500]:F3} max_us={samples[^1]:F3}"); Check(samples[9500]<20000);
        }));
        if (network)
        {
            if (!Router.IsAdministrator) { await Test("scoped public routing privileges", () => throw new UnauthorizedAccessException("Administrator required")); return (passed,total); }
            using var deadline=new CancellationTokenSource(TimeSpan.FromMinutes(3)); var token=deadline.Token;
            var folder=Path.Combine(Path.GetTempPath(),"MuseV1Public-"+Guid.NewGuid().ToString("N"));
            var paths=new List<string>();
            foreach(var sub in new[]{"AAA111","BBB222","Direct"}) { var dir=Path.Combine(folder,sub);Directory.CreateDirectory(dir);var path=Path.Combine(dir,sub=="Direct"?"testdirect.exe":"curl.exe");File.Copy(Path.Combine(Environment.SystemDirectory,"curl.exe"),path);paths.Add(path); }
            using var http=new HttpClient(new HttpClientHandler { Proxy=new WebProxy("http://192.168.170.134:15236"),UseProxy=true });
            async Task<IPAddress> Resolve(string host) {using var json=JsonDocument.Parse(await http.GetStringAsync($"https://dns.google/resolve?name={host}&type=A",token));return json.RootElement.GetProperty("Answer").EnumerateArray().Where(a=>a.GetProperty("type").GetInt32()==1).Select(a=>IPAddress.Parse(a.GetProperty("data").GetString()!)).First();}
            var google=await Resolve("www.google.com");var baidu=await Resolve("www.baidu.com");
            async Task Request(string exe,string host,IPAddress ip,RouterConfig config,bool proxy,bool fallback=false)
            {
                using var reserve=new TcpClient(AddressFamily.InterNetwork);reserve.Client.Bind(new IPEndPoint(IPAddress.Any,0));var port=((IPEndPoint)reserve.Client.LocalEndPoint!).Port;
                var logs=new List<ConnectionLog>();var gate=new object();await using var router=new Router(config,e=>{lock(gate)logs.Add(e);Console.WriteLine(e);},[port]);
                await router.StartAsync(token);reserve.Dispose();
                var start=new ProcessStartInfo(exe){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
                foreach(var arg in new[]{"--ipv4","--local-port",port.ToString(),"--noproxy","*","--resolve",$"{host}:443:{ip}","--max-time","20","-I",$"https://{host}/"})start.ArgumentList.Add(arg);
                using var child=Process.Start(start)!;var stdout=child.StandardOutput.ReadToEndAsync(token);var stderr=child.StandardError.ReadToEndAsync(token);await child.WaitForExitAsync(token);var result=await stdout;var error=await stderr;Console.WriteLine($"PUBLIC {exe} EXIT={child.ExitCode} "+result.Split('\n').FirstOrDefault(l=>l.StartsWith("HTTP/")));Check(child.ExitCode==0&&result.Contains("200"));
                lock(gate) { if(fallback)Check(logs.Any(l=>l.Pid==child.Id&&l.Result=="FAIL_OPEN_DIRECT"));else if(proxy)Check(logs.Any(l=>l.Pid==child.Id&&l.Result=="CONNECTED"));else Check(logs.Any(l=>l.Pid==child.Id&&l.Action=="DIRECT")&&!logs.Any(l=>l.Pid==child.Id&&l.Result=="CONNECTED")); }
                await router.StopAsync();Check(router.ActiveSessions==0&&router.OpenCaptureHandles==0);
            }
            RouterConfig Names()=>new(){Rules=[new(){Process="curl.exe"}]};
            await Test("A real curl google via VM",()=>Request(Path.Combine(Environment.SystemDirectory,"curl.exe"),"www.google.com",google,Names(),true));
            await Test("B unmatched process public Direct",()=>Request(paths[2],"www.baidu.com",baidu,Names(),false));
            await Test("C hash AAA name Proxy",()=>Request(paths[0],"www.google.com",google,Names(),true));
            await Test("C hash BBB name Proxy",()=>Request(paths[1],"www.google.com",google,Names(),true));
            var exact=Names();exact.Rules.Add(new(){Process="curl.exe",Path=paths[1],Action=RouteAction.DIRECT});
            await Test("D same name exact path Direct",()=>Request(paths[1],"www.baidu.com",baidu,exact,false));
            var unavailable=new TcpListener(IPAddress.Loopback,0);unavailable.Start();var deadPort=((IPEndPoint)unavailable.LocalEndpoint).Port;unavailable.Stop();var offline=Names();offline.ProxyHost="127.0.0.1";offline.ProxyPort=deadPort;
            await Test("E unreachable test upstream fail-open public Direct",()=>Request(paths[0],"www.baidu.com",baidu,offline,false,true));
        }
        Console.WriteLine($"PROCESS_V1 RESULT {passed}/{total}");return(passed,total);
    }
}



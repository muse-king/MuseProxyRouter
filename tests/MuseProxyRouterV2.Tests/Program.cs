using System.Net;
using System.Text.Json;
using MuseProxyRouterV2.Core;

if(args.Length==1 && args[0]=="--accept-recovery-tests")return await AcceptRecoveryTests.RunAsync();
if(args.Length==1 && args[0]=="--strict-identity-tests")return await StrictIdentityTests.RunAsync();
if(args.Length==1 && args[0]=="--strict-identity-offline-tests")return await StrictIdentityTests.RunAsync(socketFree:true);
if(args.Length==1 && args[0]=="--codex-version-tests")return CodexVersionTests.Run();
if(args.Length>=3 && args[0]=="--codex-rule-replay")return CodexVersionTests.Replay(args[1],args[2..]);
if(args.Length==1 && args[0]=="--udp-routing-tests")return await UdpRoutingTests.RunAsync();
if(args.Length==1 && args[0]=="--capture-lifecycle-tests") { var result=await P0Tests.RunAsync();return result.Passed==result.Total?0:1; }
if(args.Length==3 && args[0]=="--gateway-isolated-network")return await GatewayIsolatedNetwork.Run(args[1],args[2]);
if(args.Length==3 && args[0]=="--gateway-catalog-live")return await GatewayCatalogLive.Run(args[1],args[2]);
if(args.Length==2 && args[0]=="--gateway-catalog-tests")return await GatewayCatalogTests.Run(args[1]);
if(args.Length==3 && args[0]=="--verify-stable-a")
{
    var settings=XrayRuntimeSettings.Load(args[1]);
    await using var core=new XrayManager(new(settings.ExePath,settings.Sha256),settings.SecretsPath,settings.GatewayBSecretsPath,DualLineRouting.DesktopLegacyPort);
    var checks=new List<object>();bool rejected=false,canaryUntouched=false,sourceBlocked=false;
    try {
        await core.StartAsync();
        for(int i=0;i<4;i++) {
            var r=await GatewayExitProbe.QueryAsync(GatewayLine.A);checks.Add(new{Utc=DateTimeOffset.UtcNow,r.IPv4,r.Detail});
            if(r.IPv4 is null)throw new IOException("A_UNAVAILABLE");
            if(i<3)await Task.Delay(20000);
        }
        using(var socket=new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,System.Net.Sockets.SocketType.Stream,System.Net.Sockets.ProtocolType.Tcp)) {
            socket.Bind(new IPEndPoint(IPAddress.Parse("192.168.31.138"),0));using var timeout=new CancellationTokenSource(3000);
            try{await socket.ConnectAsync(new IPEndPoint(IPAddress.Parse("192.168.170.10"),15335),timeout.Token);}
            catch(OperationCanceledException){sourceBlocked=true;}catch(System.Net.Sockets.SocketException){sourceBlocked=true;}
        }
        await core.StopAsync();
        var canary=new System.Net.Sockets.TcpListener(IPAddress.Loopback,0);canary.Start();
        try {
            try{using var tunnel=await MuseProxyRouterV2.Core.Capture.ConnectTunnel.OpenAsync(new(),(IPEndPoint)canary.LocalEndpoint,_=>{},CancellationToken.None,policy:MuseProxyRouterV2.Core.Capture.ProxyFailurePolicy.STRICT_PROXY,line:GatewayLine.A);}
            catch(Exception e) when(e is System.Net.Sockets.SocketException or IOException){rejected=true;}
            canaryUntouched=!canary.Pending();
        }finally{canary.Stop();}
    }finally{await core.StopAsync();File.WriteAllText(args[2],JsonSerializer.Serialize(new{Checks=checks,Source="192.168.31.138",SourceBlocked=sourceBlocked,UpstreamAbsentRejected=rejected,NoDirectCanary=canaryUntouched,Cleanup=new[]{20828,20818,20819}.All(DualLineRouting.PortFree),Capture=false}));}
    return rejected && canaryUntouched && sourceBlocked?0:1;
}
if(args.Length==2 && args[0]=="--probe-gateways")
{
 var result=await Task.WhenAll(GatewayConnectivity.ProbeAsync(GatewayLine.A),GatewayConnectivity.ProbeAsync(GatewayLine.B));
 File.WriteAllText(args[1],JsonSerializer.Serialize(result));Console.WriteLine(JsonSerializer.Serialize(result));return 0;
}
if(args.Length==3 && args[0]=="--verify-exit-display")
{
    var settings=XrayRuntimeSettings.Load(args[1]);
    await using var core=new XrayManager(new(settings.ExePath,settings.Sha256),settings.SecretsPath,settings.GatewayBSecretsPath,DualLineRouting.DesktopLegacyPort);
    var states=new List<GatewayExitStatus>();
    try {
        await core.StartAsync();
        await Task.WhenAll(new[]{GatewayLine.A,GatewayLine.B}.Select(async line=>{
            var r=await GatewayExitProbe.QueryAsync(line);lock(states)states.Add(new GatewayExitStatus(line).Apply(r.IPv4,r.Detail,DateTimeOffset.UtcNow));
        }));
    }finally{await core.StopAsync();}
    File.WriteAllText(args[2],JsonSerializer.Serialize(new{States=states,Cleanup=new[]{20828,20818,20819}.All(DualLineRouting.PortFree),Capture=false}));return states.Any(s=>s.Line==GatewayLine.A && s.Online)?0:1;
}
if(args.Length==3 && args[0]=="--verify-gateway-a")
{
    var settings=XrayRuntimeSettings.Load(args[1]);
    await using var core=new XrayManager(new(settings.ExePath,settings.Sha256),settings.SecretsPath,settings.GatewayBSecretsPath,DualLineRouting.DesktopLegacyPort);
    string? exit=null,error=null;bool blocked=false;
    try {
        await core.StartAsync();
        using var handler=new HttpClientHandler{Proxy=new WebProxy("http://127.0.0.1:20818"),UseProxy=true};
        using var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(20)};
        exit=(await http.GetStringAsync("https://api.ipify.org")).Trim();
        if(!IPAddress.TryParse(exit,out _))throw new IOException("Invalid exit response");
        using var bh=new HttpClientHandler{Proxy=new WebProxy("http://127.0.0.1:20819"),UseProxy=true};
        using var b=new HttpClient(bh){Timeout=TimeSpan.FromSeconds(6)};
        try{await b.GetStringAsync("https://api.ipify.org");}catch(HttpRequestException){blocked=true;}catch(TaskCanceledException){blocked=true;}
        if((await http.GetStringAsync("https://api.ipify.org")).Trim()!=exit)throw new IOException("A recovery mismatch");
    }catch(Exception e){error=e.GetType().Name;}
    finally {await core.StopAsync();}
    File.WriteAllText(args[2],JsonSerializer.Serialize(new{ExitA=exit,Error=error,BRejected=blocked,Cleanup=new[]{20828,20818,20819}.All(DualLineRouting.PortFree),Capture=false}));
    return error is null && blocked?0:1;
}
if(args.Length==3 && args[0]=="--verify-managed-core")
{
    var settings=XrayRuntimeSettings.Load(args[1]);
    await using var core=new XrayManager(new(settings.ExePath,settings.Sha256),settings.SecretsPath,settings.GatewayBSecretsPath,DualLineRouting.DesktopLegacyPort);
    bool pass=false;int? first=null,second=null;
    try {
        await core.StartAsync();first=core.OwnedPid;
        await core.StartAsync();if(first is null || first!=core.OwnedPid)throw new InvalidOperationException("Duplicate start");
        await core.StopAsync();
        await core.StartAsync();second=core.OwnedPid;
        if(second is null)throw new InvalidOperationException("Restart failed");
        pass=true;
    }
    finally {
        await core.StopAsync();
        File.WriteAllText(args[2],JsonSerializer.Serialize(new{Pass=pass,StartPid=first,RestartPid=second,DuplicateStartSafe=pass,
            Cleanup=new[]{20828,20818,20819}.All(DualLineRouting.PortFree),Capture=false,Credentials="DPAPI_CURRENT_USER",ProductionPort20808Touched=false}));
    }
    return pass?0:1;
}
if(args.Length is 3 or 4 && args[0]=="--dual-live")return await DualLineLive.Run(args[1],args[2],args.Length==4?args[3]:"api.ipify.org");
if(args.Length==2&&args[0]=="--capture-client-bind")return await CaptureFixtureClient.Run(Path.GetFullPath(args[1]));
if(args.Length==6&&args[0]=="--verify-real-capture")return await RealCaptureAcceptance.Run(args[1],args[2],args[3],args[4],args[5]);
if(args.Length==6&&args[0]=="--verify-shared-capture")return await RealCaptureAcceptance.Run(args[1],args[2],args[3],args[4],args[5],true);
if(args.Length==2&&args[0]=="--import-gateway-stdin")
{var credential=JsonSerializer.Deserialize<GatewayCredential>(Console.In.ReadToEnd())??throw new InvalidDataException();GatewaySecrets.Save(credential,Path.GetFullPath(args[1]));return 0;}

if(args.Length==2&&args[0]=="--verify-capture-filter")return CaptureSafetyFixTests.NativeFilter(args[1]);
if(args.Length==4&&args[0]=="--verify-capture-isolation")return await CaptureSafetyFixTests.NativeProcesses(args[1],args[2],args[3]);

if(args.Length==2&&args[0]=="--verify-native-checksum")
{
    bool helper=false,driver=false;string? failure=null;
    try
    {
        byte[] packet=new byte[40];packet[0]=0x45;packet[3]=40;packet[8]=64;packet[9]=6;
        packet[12]=127;packet[15]=1;packet[16]=198;packet[17]=51;packet[18]=100;packet[19]=1;packet[32]=0x50;
        helper=MuseProxyRouterV2.Core.Capture.Native.WinDivertHelperCalcChecksums(packet,40,new byte[80],0);
        driver=ExistingCaptureDriver.Ready();
    }
    catch(Exception error){failure=error.GetType().Name+"/0x"+error.HResult.ToString("X8");}
    File.WriteAllText(args[1],JsonSerializer.Serialize(new{Helper=helper,ExistingDriverReadOnlyReady=driver,Error=failure,CaptureOpened=false,DriverInstalled=false,DriverReloaded=false},new JsonSerializerOptions{WriteIndented=true}));
    return helper&&driver?0:1;
}

if(args.Length==4&&args[0]=="--verify-xray")return await XrayTests.VerifyAsync(args[1],args[2],args[3]);
if(args.Length==4&&args[0]=="--verify-local-recovery")return await RecoveryTests.VerifyLocalAsync(args[1],args[2],args[3]);
if(args.Length==3&&args[0]=="--verify-safety-lifecycle")return await FinalSafetyTests.Native(args[1],args[2]);
if(args.Length==3&&args[0]=="--verify-safety-timeout60")return await FinalSafetyTests.Native(args[1],args[2],timeoutSeconds:60);
if(args.Length==3&&args[0]=="--crash-safety-lifecycle")return await FinalSafetyTests.Native(args[1],args[2],true);
if(args.Length==1&&args[0]=="--lifetime-child"){await Task.Delay(60000);return 0;}
if(args.Length==2&&args[0]=="--owner-crash")return await RecoveryTests.OwnerFixture(args[1],true);
if(args.Length==2&&args[0]=="--owner-exit")return await RecoveryTests.OwnerFixture(args[1],false);
int passed=0,total=0;var rows=new List<object>();
void Check(bool v){if(!v)throw new InvalidOperationException("Assertion failed");}
void Test(string n,Action a){total++;try{a();passed++;rows.Add(new{Name=n,Status="PASS"});}catch(Exception e){rows.Add(new{Name=n,Status="FAIL",Error=e.GetType().Name});}}
void Invalid(Configuration c){bool rejected=false;try{c.Validate();}catch(InvalidDataException){rejected=true;}Check(rejected);}
var root=Path.Combine(Path.GetTempPath(),"MuseV2Fixture-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);var store=new ConfigurationStore(Path.Combine(root,"config.json"));var c=Configuration.Default();
Test("four audited defaults",()=>{c.Validate();Check(c.ProcessRules.Count==4&&c.ProcessRules.All(r=>r.Enabled));});
Test("management defaults OFF",()=>Check(!c.Enabled&&!c.RunAtLogin));
Test("fixed local proxy",()=>Check(c.ProxyTarget.Host=="127.0.0.1"&&c.ProxyTarget.Port==10808));
Test("missing config initialized",()=>Check(store.LoadOrCreate().ProcessRules.Count==4));
Test("enabled config persists with backup",()=>{c.Enabled=true;store.Save(c);Check(store.LoadOrCreate().Enabled&&File.Exists(store.PathName+".bak"));});
Test("all default rules match",()=>{var m=new RuleMatcher(c);Check(c.ProcessRules.All(r=>m.Matches(r.ProcessName)));});
Test("case insensitive",()=>Check(new RuleMatcher(c).Matches("CHROME.EXE")));
Test("other process unmatched",()=>Check(!new RuleMatcher(c).Matches("xray.exe")));
Test("disabled rule unmatched",()=>{c.ProcessRules[0].Enabled=false;Check(!new RuleMatcher(c).Matches("ChatGPT.exe"));c.ProcessRules[0].Enabled=true;});
Test("stop disables matches",()=>{c.Enabled=false;Check(!new RuleMatcher(c).Matches("codex.exe"));});
Test("duplicate rejected",()=>{var x=Configuration.Default();x.ProcessRules.Add(new(){ProcessName="CODEX.EXE"});Invalid(x);});
Test("wildcard rejected",()=>Invalid(new(){ProcessRules=[new(){ProcessName="*.exe"}]}));
Test("remote proxy rejected",()=>Invalid(new(){ProxyTarget=new(){Host="192.168.170.134"}}));
Test("corrupt JSON never overwritten",()=>{File.WriteAllText(store.PathName,"{broken");bool fail=false;try{store.LoadOrCreate();}catch(JsonException){fail=true;}Check(fail&&File.ReadAllText(store.PathName)=="{broken");});
Test("loopback listening detection",()=>Check(ListenerProbe.FromEndpoints([new(IPAddress.Loopback,10808)]).State==ListenerState.Listening));
Test("wildcard listening detection",()=>Check(ListenerProbe.FromEndpoints([new(IPAddress.Any,10808)]).State==ListenerState.Listening));
Test("unrelated endpoint not listening",()=>Check(ListenerProbe.FromEndpoints([new(IPAddress.Loopback,10809)]).State==ListenerState.NotListening));
Test("real Windows listener read",()=>Check(ListenerProbe.Read().State!=ListenerState.Unknown));
RoutingTests.Run(Test, Check, root);
XrayTests.Run(Test, Check, root);
RecoveryTests.Run(Test, Check, root);
TunSafetyTests.Run(Test, Check);
FailureRecoveryTests.Run(Test, Check,root);
FinalSafetyTests.Run(Test,Check,root);
Phase1BTests.Run(Test,Check,root);
CaptureIntegrationTests.Run(Test,Check);
DualLineTests.Run(Test,Check);
DesktopIntegrationTests.Run(Test,Check);
GatewayExitTests.Run(Test,Check);
CaptureSafetyFixTests.Run(Test,Check);
foreach(var suite in new (string Name,Func<Task<(int Passed,int Total)>> Run)[]{
    ("MigratedP0",()=>P0Tests.RunAsync()),("MigratedLifecycle",()=>LifecycleTests.RunAsync(false)),
    ("MigratedRules",()=>RuleSnapshotTests.RunAsync()),("MigratedProcess",()=>ProcessV1Tests.RunAsync(false)),
    ("MigratedIPv4",()=>IPv4OnlyTests.RunAsync()),("MigratedRelay",()=>RemediationTests.RunAsync(false,false))})
{var result=await suite.Run();passed+=result.Passed;total+=result.Total;rows.Add(new{Name=suite.Name,Passed=result.Passed,Total=result.Total,Status=result.Passed==result.Total?"PASS":"FAIL"});}
var candidate = Configuration.Default(); candidate.Enabled = true;
if(args.Length>0){
    File.WriteAllText(args[0]+".candidate.json", SingBoxConfiguration.Generate(candidate));
    File.WriteAllText(args[0]+".xray-chain.json", SingBoxConfiguration.Generate(candidate,localPort:20808));
    File.WriteAllText(args[0],JsonSerializer.Serialize(new{Passed=passed,Total=total,Results=rows,FixtureRoot=root,ActualListener=ListenerProbe.Read().State.ToString(),Capture=false,Forwarding=false,StartupRegistryModified=false,RoutingValidation="OFFLINE_MOCK_AND_NATIVE_PROCESS_LIFETIME_ONLY"},new JsonSerializerOptions{WriteIndented=true}));
}
Console.WriteLine($"RESULT {passed}/{total}");return passed==total?0:1;

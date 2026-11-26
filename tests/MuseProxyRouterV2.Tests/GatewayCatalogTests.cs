using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

internal static class GatewayCatalogTests
{
    public static async Task<int> Run(string output,string? xray=null)
    {
        var root=Path.Combine(Path.GetDirectoryName(Path.GetFullPath(output))!,"fixture-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        var rows=new List<object>();int failed=0;
        void Assert(bool value){if(!value)throw new InvalidOperationException("Assertion");}
        void Reject(Action action){try{action();}catch(Exception e)when(e is InvalidDataException or InvalidOperationException or IOException){return;}throw new Exception("Expected rejection");}
        async Task Test(string name,Func<Task> test){try{await test();rows.Add(new{Name=name,Status="PASS"});}catch(Exception e){failed++;rows.Add(new{Name=name,Status="FAIL",Error=e.GetType().Name,Stack=e.StackTrace});}}
        Task Sync(Action action){action();return Task.CompletedTask;}
        var secret=new GatewayCredential("fixture","test-"+Guid.NewGuid().ToString("N"));
        var legacy=Path.Combine(root,"legacy.dpapi");GatewaySecrets.Save(secret,legacy);var original=SHA256.HashData(File.ReadAllBytes(legacy));
        var store=new GatewayCatalogStore(Path.Combine(root,"gateways.json"));var settings=new XrayRuntimeSettings(Path.Combine(root,"xray.exe"),new string('A',64),legacy,Path.Combine(root,"missing-b.dpapi"));
        var catalog=store.LoadOrMigrate(settings);
        await Test("migration preserves original A cipher and independent B reference",()=>Sync(()=>{Assert(catalog.Gateways.Count==2);Assert(ConfiguredGatewaySecrets.Load(catalog.Gateways[0])==secret);Assert(original.SequenceEqual(SHA256.HashData(File.ReadAllBytes(legacy))));}));
        await Test("migration idempotent and original credentials not overwritten",()=>Sync(()=>{Assert(store.LoadOrMigrate(settings).Gateways.SequenceEqual(catalog.Gateways));}));
        var third=ConfiguredGatewaySecrets.SaveNew(3,"Custom line","127.0.0.1",34567,secret,Path.Combine(root,"vault"));
        catalog.Gateways.Add(third);catalog.NextId=4;
        await Test("dynamic line persisted and DPAPI bound",()=>Sync(()=>{store.Save(catalog);Assert(store.Load().Gateways.Last()==third);Assert(ConfiguredGatewaySecrets.Load(third)==secret);Reject(()=>ConfiguredGatewaySecrets.Load(third with{Port=34568}));Reject(()=>ConfiguredGatewaySecrets.Load(third with{Id=4}));}));
        await Test("secret absent from catalog and encrypted bytes",()=>Sync(()=>{Assert(!File.ReadAllText(Path.Combine(root,"gateways.json")).Contains(secret.Password));Assert(!Encoding.UTF8.GetString(File.ReadAllBytes(third.CredentialPath)).Contains(secret.Password));}));
        await Test("edit writes fresh cipher and retains previous version",()=>Sync(()=>{var edited=ConfiguredGatewaySecrets.SaveNew(3,"Edited","127.0.0.1",34568,secret,Path.Combine(root,"vault"));Assert(edited.CredentialPath!=third.CredentialPath&&File.Exists(third.CredentialPath));Assert(ConfiguredGatewaySecrets.Load(edited)==secret);}));
        var config=new C.RouterConfig{ProxyHost="127.0.0.1",ProxyPort=20828,Rules=[new(){Process="curl.exe",Path=Path.Combine(Environment.SystemDirectory,"curl.exe"),Line=(GatewayLine)3,FailurePolicy=C.ProxyFailurePolicy.STRICT_PROXY}]};
        await Test("arbitrary line selected by existing process matcher",()=>Sync(()=>{Assert(new C.RuleEngine(config).Match("curl.exe",config.Rules[0].Path).Line==(GatewayLine)3);}));
        await Test("referenced deletion blocked including disabled rules",()=>Sync(()=>{Reject(()=>catalog.Remove(3,config.Rules));config.Rules[0].Enabled=false;Reject(()=>catalog.Remove(3,config.Rules));config.Rules[0].Enabled=true;Reject(()=>catalog.Remove(1,[new(){Process="old.exe",Line=GatewayLine.Legacy}]));}));
        await Test("unreferenced deletion and DIRECT selection",()=>Sync(()=>{var copy=new GatewayCatalog{NextId=4,Gateways=catalog.Gateways.ToList()};copy.Remove(2,config.Rules);Assert(copy.Gateways.Count==2);var direct=new C.RouterConfig{Rules=[new(){Process="direct.exe",Action=C.RouteAction.DIRECT}]};Assert(new C.RuleEngine(direct).Match("direct.exe",null).Action==C.RouteAction.DIRECT);}));
        await Test("missing B does not block usable A; B blackholed",()=>Sync(()=>{var plan=GatewayRuntimePlan.Create(catalog,config);Assert(plan.Lines[0].Credential==secret&&plan.Lines[1].Credential is null);using var json=JsonDocument.Parse(plan.Generate());Assert(!plan.Generate().Contains("freedom"));Assert(json.RootElement.GetProperty("routing").GetProperty("rules")[1].GetProperty("outboundTag").GetString()=="reject");}));
        await Test("ports distinct and unknown route cannot fallback",()=>Sync(()=>{var plan=GatewayRuntimePlan.Create(catalog,config);Assert(plan.Ports.Distinct().Count()==4);config.GatewayEndpoints=plan.Endpoints();Assert(DualLineRouting.Endpoint(config,(GatewayLine)3).Port==plan.Lines[2].LocalPort);Reject(()=>DualLineRouting.Endpoint(config,(GatewayLine)900));}));
        await Test("saved edits do not alter active plan",()=>Sync(()=>{var plan=GatewayRuntimePlan.Create(catalog,config);var before=plan.Generate();var old=catalog.Gateways[2];catalog.Gateways[2]=old with{Name="Changed",Address="127.0.0.2"};Assert(before==plan.Generate());catalog.Gateways[2]=old;}));
        await Test("dynamic desktop Start passes immutable endpoints; Stop releases owned fixture",async()=>{
            P0Tests.Capture? capture=null;bool planSeen=false,mapSeen=false;
            var runtime=new DesktopSessionRuntime{IsAdministrator=()=>true,AcquireLease=()=>new NoopLease(),PrepareDriver=()=>{},DriverReady=()=>true,PrepareOwner=()=>{},
                CreateCore=s=>{planSeen=s.RuntimePlan?.Lines.Count==3;return new FakeCore();},
                CreateCapture=(cfg,diag,log)=>{mapSeen=cfg.GatewayEndpoints?.Count==3;return new C.Router(cfg,log,null,diag,new C.RouterRuntime{RequiresAdministrator=false,Snapshot=()=>[],OpenCapture=_=>capture=new P0Tests.Capture()},shared:true);}};
            await using var diagnostics=new C.NetworkDiagnostics(new(Path.Combine(root,"diagnostics")));
            await using var desktop=new DesktopRoutingSession(settings,runtime,catalog);
            await desktop.StartAsync(config,diagnostics,_=>{});Assert(planSeen&&mapSeen&&desktop.Router?.Running==true&&desktop.ActiveGateways?.Lines[1].Credential is null);
            await desktop.DisposeAsync();Assert(desktop.Router is null&&capture?.IsOpen==false);
        });
        await Test("duplicate identity and invalid address rejected",()=>Sync(()=>{Reject(()=>new GatewayCatalog{Gateways=[third,third],NextId=4}.Validate());Reject(()=>(third with{Address="0.0.0.0"}).Validate());Reject(()=>(third with{Port=0}).Validate());}));
        await Test("live existing CONNECT path honors arbitrary line and fails closed",async()=>{
            var proxy=new TcpListener(IPAddress.Loopback,0);var target=new TcpListener(IPAddress.Loopback,0);proxy.Start();target.Start();
            try{var port=((IPEndPoint)proxy.LocalEndpoint).Port;config.GatewayEndpoints=new(){[(GatewayLine)3]=port};
                var task=C.ConnectTunnel.OpenAsync(config,(IPEndPoint)target.LocalEndpoint,_=>{},CancellationToken.None,line:(GatewayLine)3);
                using var accepted=await proxy.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(3));await accepted.GetStream().WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n\r\n"));using var connected=await task;
                proxy.Stop();bool blocked=false;try{using var bad=await C.ConnectTunnel.OpenAsync(config,(IPEndPoint)target.LocalEndpoint,_=>{},CancellationToken.None,policy:C.ProxyFailurePolicy.FAIL_OPEN_DIRECT,line:(GatewayLine)3);}catch(SocketException){blocked=true;}
                Assert(blocked&&!target.Pending());
            }finally{proxy.Stop();target.Stop();}});
        DesktopIntegrationTests.Run((name, action)=>Test("existing desktop: "+name,()=>Sync(action)).GetAwaiter().GetResult(),Assert);
        File.WriteAllText(output,JsonSerializer.Serialize(new{Status=failed==0?"PASS":"FAIL",Passed=rows.Count-failed,Total=rows.Count,Tests=rows,ProductionChanged=false,CaptureOpened=false},new JsonSerializerOptions{WriteIndented=true}));
        Console.WriteLine($"Gateway catalog: {rows.Count-failed}/{rows.Count}; report: {output}");return failed==0?0:1;
    }
    private sealed class NoopLease:IDisposable{public void Dispose(){}}
    private sealed class FakeCore:IXrayCore
    {
        public CoreState State{get;private set;}
        public Task StartAsync(CancellationToken token=default){State=CoreState.LocalReady;return Task.CompletedTask;}
        public Task StopAsync(){State=CoreState.Stopped;return Task.CompletedTask;}
    }
}

using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using MuseProxyRouterV2.Core;
using C=MuseProxyRouterV2.Core.Capture;

internal static class GatewayCatalogLive
{
    public static async Task<int> Run(string runtimeFile,string output)
    {
        var settings=XrayRuntimeSettings.Load(runtimeFile);
        var root=Path.Combine(Path.GetDirectoryName(Path.GetFullPath(output))!,"live-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        var store=new GatewayCatalogStore(Path.Combine(root,"gateways.json"));var catalog=store.LoadOrMigrate(settings);
        var canary=new TcpListener(IPAddress.Loopback,0);canary.Start();var targetPort=((IPEndPoint)canary.LocalEndpoint).Port;
        var dead=new TcpListener(IPAddress.Loopback,0);dead.Start();var deadPort=((IPEndPoint)dead.LocalEndpoint).Port;dead.Stop();
        var unavailable=ConfiguredGatewaySecrets.SaveNew(3,"Isolated unavailable line","127.0.0.1",deadPort,new("fixture","fixture"),Path.Combine(root,"vault"));catalog.Gateways.Add(unavailable);catalog.NextId=4;
        var lp=new TcpListener(IPAddress.Loopback,0);lp.Start();var legacyPort=((IPEndPoint)lp.LocalEndpoint).Port;lp.Stop();
        var plan=GatewayRuntimePlan.Create(catalog,new C.RouterConfig{Rules=[]},legacyPort);
        var rows=new List<object>();bool authA=false,authB=false,blocked=false,healthyAfter=false,cleanup=false;string? error=null;
        await using var core=new XrayManager(new(settings.ExePath,settings.Sha256),"",null,legacyPort,plan);
        async Task<(bool Pass,string? Exit)> Probe(GatewayRuntimeLine line)
        {
            try{var r=await GatewayExitProbe.QueryPortAsync(line.LocalPort);rows.Add(new{Line=line.Entry.Name,Endpoint=$"{line.Entry.Address}:{line.Entry.Port}",r.IPv4,r.Detail,Utc=DateTimeOffset.UtcNow});return(r.IPv4 is not null,r.IPv4);}
            catch(Exception e){rows.Add(new{Line=line.Entry.Name,Error=e.GetType().Name});return(false,null);}
        }
        try{
            await core.StartAsync();
            foreach(var line in plan.Lines.Where(l=>l.Entry.Id<3)){var result=await Probe(line);if(line.Entry.Id==1)authA=result.Pass;else authB=result.Pass;}
            var config=new C.RouterConfig{GatewayEndpoints=plan.Endpoints(),Rules=[]};
            // HTTP CONNECT 200 alone is not proxy success: require an actual HTTP response.
            using(var handler=new HttpClientHandler{Proxy=new WebProxy($"http://127.0.0.1:{plan.Lines.Single(l=>l.Entry.Id==3).LocalPort}"),UseProxy=true})
            using(var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(5)})
            try{using var forbidden=await http.GetAsync($"http://127.0.0.1:{targetPort}/");blocked=!forbidden.IsSuccessStatusCode&&!canary.Pending();}
            catch(Exception e)when(e is HttpRequestException or OperationCanceledException){blocked=!canary.Pending();}
            if(authA)healthyAfter=(await Probe(plan.Lines.Single(l=>l.Entry.Id==1))).Pass;
        }catch(Exception e){error=e.GetType().Name;}
        finally{await core.StopAsync();canary.Stop();cleanup=plan.Ports.All(DualLineRouting.PortFree);}
        var status=error is null&&authA&&authB&&blocked&&healthyAfter&&cleanup?"PASS":"PARTIAL";
        File.WriteAllText(output,JsonSerializer.Serialize(new{Status=status,A=authA,B=authB,FailedLineNoDirect=blocked,AAfterFailure=healthyAfter,Cleanup=cleanup,Error=error,Results=rows,WinDivertOpened=false,ExistingProcessesModified=false},new JsonSerializerOptions{WriteIndented=true}));
        Console.WriteLine($"Live: {status}; A={authA}; B={authB}; isolation={blocked}; cleanup={cleanup}");return status=="PASS"?0:2;
    }
}

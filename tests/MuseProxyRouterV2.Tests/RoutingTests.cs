using System.Text.Json;
using MuseProxyRouterV2.Core;

static class RoutingTests
{
    internal static void Run(Action<string, Action> test, Action<bool> check, string root)
    {
        var c = Configuration.Default(); c.Enabled = true;
        string json = SingBoxConfiguration.Generate(c);
        File.WriteAllText(Path.Combine(root, "sing-box-candidate.json"), json);
        using var doc = JsonDocument.Parse(json);
        var route = doc.RootElement.GetProperty("route");
        var rules = route.GetProperty("rules");
        test("unmatched final DIRECT", () => check(route.GetProperty("final").GetString() == "direct"));
        test("proxy endpoint SOCKS5 loopback", () => { var p = doc.RootElement.GetProperty("outbounds")[0]; check(p.GetProperty("server").GetString() == "127.0.0.1" && p.GetProperty("server_port").GetInt32() == 10808 && p.GetProperty("version").GetString() == "5"); });
        test("UDP not disabled by TCP-only outbound", () => check(!doc.RootElement.GetProperty("outbounds")[0].TryGetProperty("network", out _)));
        test("provider recursion exclusion first", () => check(rules[0].GetProperty("process_name").EnumerateArray().Any(x => x.GetString() == "sing-box.exe") && rules[0].GetProperty("outbound").GetString() == "direct"));
        test("private LAN bypass precedes process proxy", () => check(rules[1].GetProperty("ip_cidr").EnumerateArray().Any(x => x.GetString() == "192.168.0.0/16")));
        test("default proxy selector excludes sandbox service", () => check(!rules[2].GetProperty("process_name").EnumerateArray().Any(x => x.GetString() == "codex-windows-sandbox-service.exe")));
        test("IPv4-only TUN address", () => check(doc.RootElement.GetProperty("inbounds")[0].GetProperty("address").EnumerateArray().All(x => !x.GetString()!.Contains(':'))));
        test("sensitive provider log disabled", () => check(doc.RootElement.GetProperty("log").GetProperty("disabled").GetBoolean()));
        test("disabled rules excluded", () => { var x = Configuration.Default(); x.Enabled = true; x.ProcessRules[0].Enabled = false; using var d = JsonDocument.Parse(SingBoxConfiguration.Generate(x)); check(!d.RootElement.GetProperty("route").GetProperty("rules")[2].GetProperty("process_name").EnumerateArray().Any(v => v.GetString() == "ChatGPT.exe")); });
        test("disabled manager has no proxy selector", () => { using var d = JsonDocument.Parse(SingBoxConfiguration.Generate(Configuration.Default())); check(d.RootElement.GetProperty("route").GetProperty("rules").GetArrayLength() == 2); });
        test("self proxy rule rejected", () => { var x = Configuration.Default(); x.ProcessRules.Add(new() { ProcessName = "sing-box.exe" }); bool rejected = false; try { SingBoxConfiguration.Generate(x); } catch (InvalidDataException) { rejected = true; } check(rejected); });
        test("sandbox helper requires audit", () => { var x = Configuration.Default(); x.ProcessRules.Add(new() { ProcessName = "codex-windows-sandbox-service.exe" }); bool rejected = false; try { SingBoxConfiguration.Generate(x); } catch (InvalidDataException) { rejected = true; } check(rejected); });
        var qualified = new RoutingPermission(true, true, true, true);
        void Start(RoutingController control, RoutingPermission p) => control.StartAsync(c, p).GetAwaiter().GetResult();
        test("default gate never invokes provider", () => { var p = new FakeProvider(); var x = new RoutingController(p); Start(x, new()); check(p.Starts == 0 && x.Snapshot.State == RoutingState.Blocked); });
        test("each qualification gate required", () => { foreach (var permission in new[] { new RoutingPermission(false,true,true,true), new RoutingPermission(true,false,true,true), new RoutingPermission(true,true,false,true), new RoutingPermission(true,true,true,false) }) { var p = new FakeProvider(); Start(new(p),permission); check(p.Starts == 0); } });
        test("mock start never claims verified traffic", () => { var x = new RoutingController(new FakeProvider()); Start(x, qualified); check(x.Snapshot.State == RoutingState.ActiveUnverified && x.Snapshot.RealConnections is null); });
        test("unexpected component exit visible without auto recovery", () => { var p = new FakeProvider(); var x = new RoutingController(p); Start(x,qualified); p.IsAlive=false; check(x.Snapshot.State==RoutingState.Faulted && p.Starts==1); });
        test("duplicate start prevented", () => { var p = new FakeProvider(); var x = new RoutingController(p); Start(x, qualified); Start(x,qualified); check(p.Starts == 1); });
        test("concurrent starts serialized", () => { var p = new FakeProvider(); var x = new RoutingController(p); Task.WhenAll(Enumerable.Range(0,20).Select(_ => x.StartAsync(c,qualified))).GetAwaiter().GetResult(); check(p.Starts == 1); });
        test("mock stop and manual restart", () => { var p = new FakeProvider(); var x = new RoutingController(p); Start(x,qualified); x.StopAsync().GetAwaiter().GetResult(); check(x.Snapshot.State == RoutingState.Stopped); Start(x,qualified); check(p.Starts == 2 && p.Stops == 1); });
        test("provider error retained no auto restart", () => { var p = new FakeProvider { FailStart = true }; var x = new RoutingController(p); try { Start(x,qualified); } catch (IOException) {} check(x.Snapshot.State == RoutingState.Faulted && x.Snapshot.Detail.Contains("IOException")); try { Start(x,qualified); } catch (InvalidOperationException) {} check(p.Starts == 1); });
        test("failed stop blocks recovery", () => { var p = new FakeProvider { FailStop = true }; var x = new RoutingController(p); Start(x,qualified); try { x.StopAsync().GetAwaiter().GetResult(); } catch (IOException) {} check(x.Snapshot.State == RoutingState.RecoveryRequired); try { Start(x,qualified); } catch (InvalidOperationException) {} check(p.Starts == 1); });
        test("blocked stop never touches provider", () => { var p = new FakeProvider(); var x = new RoutingController(p); Start(x,new()); x.StopAsync().GetAwaiter().GetResult(); check(p.Stops == 0); });
        test("cancelled start does not create component", () => { var p = new FakeProvider(); var x = new RoutingController(p); using var cancel = new CancellationTokenSource(); cancel.Cancel(); try { x.StartAsync(c,qualified,cancel.Token).GetAwaiter().GetResult(); } catch (OperationCanceledException) {} check(p.Starts == 0); });
        test("native hash mismatch prevents execution", () => { var file = Path.Combine(root,"not-executable.exe"); File.WriteAllText(file,"fixture"); var p = new SingBoxProvider(new(file,new string('0',64)),root); bool rejected = false; try { p.StartAsync("{}",default).GetAwaiter().GetResult(); } catch (InvalidDataException) { rejected = true; } check(rejected); p.StopAsync(default).GetAwaiter().GetResult(); });
    }
    private sealed class FakeProvider : IRoutingProvider, IRoutingHealth
    {
        public bool IsAlive { get; set; } = true;
        public int Starts, Stops; public bool FailStart, FailStop;
        public Task StartAsync(string json,CancellationToken token) { Starts++; if(FailStart)throw new IOException("fixture"); return Task.CompletedTask; }
        public Task StopAsync(CancellationToken token) { Stops++; if(FailStop)throw new IOException("fixture"); return Task.CompletedTask; }
    }
}


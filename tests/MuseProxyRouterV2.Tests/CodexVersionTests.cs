using System.Net;
using System.Text.Json;
using MuseProxyRouterV2.Core;
using MuseProxyRouterV2.Core.Capture;
using ProcessRule = MuseProxyRouterV2.Core.Capture.ProcessRule;

internal static class CodexVersionTests
{
    private static readonly FlowKey Flow = new(IPAddress.Parse("192.0.2.10"), 41001, IPAddress.Parse("198.51.100.10"), 443);
    private static readonly string DesktopOld = Desktop("26.1027.3384.0");
    private static readonly string DesktopNew = Desktop("26.1103.3517.0");
    private static readonly string BackendOld = Backend("22cfb1d302613eae");
    private static readonly string BackendNew = Backend("14b838c1d074ff01");
    private static readonly VerifiedProcessIdentity DesktopOwner = new(500, 2000, DesktopNew);
    private static readonly VerifiedProcessIdentity BackendOwner = new(501, 2100, BackendNew);

    private static string Desktop(string version) => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps",
        $"OpenAI.Codex_{version}_x64__2p2nqsd0c76g0", "app", "ChatGPT.exe");
    private static string Backend(string slot) => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "OpenAI", "Codex", "bin", slot, "codex.exe");

    private static ProcessRule Proxy(string path, int line) => new()
    {
        Process = Path.GetFileName(path), Path = path, Line = (GatewayLine)line,
        FailurePolicy = ProxyFailurePolicy.STRICT_PROXY
    };

    private static RouterConfig Config(params ProcessRule[] rules) =>
        new() { ProxyHost = "127.0.0.1", ProxyPort = 20828, Rules = rules.ToList() };

    private static RouteDecision Match(RouterConfig config, VerifiedProcessIdentity owner,
        CodexOrigin origin = CodexOrigin.Verified) => new RuleEngine(config).Match(owner, _ => origin);

    private static void Check(bool value)
    {
        if (!value) throw new InvalidOperationException("Unexpected Codex rule decision");
    }

    private static bool IsProxy(RouteDecision decision, int line) =>
        !decision.Blocked && decision.Action == RouteAction.PROXY
        && (int)decision.Line == line && decision.FailurePolicy == ProxyFailurePolicy.STRICT_PROXY;

    public static int Run()
    {
        var passed = 0;
        var total = 0;
        void Test(string name, Action check)
        {
            total++;
            try { check(); passed++; Console.WriteLine("PASS CODEX " + name); }
            catch (Exception error) { Console.WriteLine($"FAIL CODEX {name} ({error.GetType().Name})"); }
        }

        var legacy = Config(Proxy(DesktopOld, 3), Proxy(BackendOld, 4));
        Test("versioned full-path comparison reproduces the miss", () =>
        {
            var engine = new RuleEngine(legacy);
            Check(engine.Match("ChatGPT.exe", DesktopNew).Rule == "KNOWN_UNCONFIGURED_DIRECT");
            Check(engine.Match("codex.exe", BackendNew).Rule == "KNOWN_UNCONFIGURED_DIRECT");
        });
        Test("packaged GUI and network-service children retain desktop rule", () =>
        {
            Check(IsProxy(Match(legacy, DesktopOwner), 3));
            Check(IsProxy(Match(legacy, DesktopOwner with { Pid = 502, CreationTime = 2150 }), 3));
        });
        Test("new extracted app-server and exec-server keep their own line", () =>
        {
            Check(IsProxy(Match(legacy, BackendOwner), 4));
            Check(IsProxy(Match(legacy, BackendOwner with { Pid = 601, CreationTime = 3100 }), 4));
        });
        Test("later package releases and runtime slots use the same saved rules", () =>
        {
            Check(IsProxy(Match(legacy, DesktopOwner with { Path = Desktop("27.1.2.0") }), 3));
            Check(IsProxy(Match(legacy, BackendOwner with { Path = Backend("0123456789abcdef") }), 4));
        });
        Test("backend and desktop rules stay separate", () =>
        {
            Check(Match(Config(Proxy(DesktopOld, 3)), BackendOwner).Action == RouteAction.DIRECT);
            Check(Match(Config(Proxy(BackendOld, 4)), DesktopOwner).Action == RouteAction.DIRECT);
        });
        Test("case differences in executable and package fields are allowed", () =>
            Check(IsProxy(Match(legacy, DesktopOwner with { Path = DesktopNew.ToUpperInvariant() }), 3)));
        Test("another profile, publisher, executable or directory stays outside the rule", () =>
        {
            string[] unrelated = [
                @"C:\Other\codex.exe",
                BackendNew.Replace(@"\OpenAI\", @"\OtherVendor\", StringComparison.Ordinal),
                BackendNew.Replace(@"\bin\", @"\bin-copy\", StringComparison.Ordinal),
                Backend("staging012345678"),
                Path.Combine(Path.GetDirectoryName(BackendNew)!, "nested", "codex.exe"),
                Path.ChangeExtension(BackendNew, ".dll"),
                DesktopNew.Replace("2p2nqsd0c76g0", "wrongpublisher", StringComparison.Ordinal),
                DesktopNew.Replace("OpenAI.Codex_", "OpenAI.ChatGPT_", StringComparison.Ordinal),
                DesktopNew.Replace(@"\app\", @"\app-copy\", StringComparison.Ordinal),
                DesktopNew.Replace(@"\WindowsApps\", @"\WindowsApps-copy\", StringComparison.Ordinal),
                Path.Combine(Path.GetDirectoryName(DesktopNew)!, "node.exe")
            ];
            var engine = new RuleEngine(legacy);
            foreach (var path in unrelated)
            {
                var decision = engine.Match(BackendOwner with { Path = path }, _ => throw new InvalidOperationException("Out-of-scope proof requested"));
                Check(decision.Action == RouteAction.DIRECT && !decision.Blocked);
            }
        });
        Test("wrong package and independently launched backend do not inherit routing", () =>
        {
            Check(Match(legacy, DesktopOwner, CodexOrigin.Unrelated).Action == RouteAction.DIRECT);
            Check(Match(legacy, BackendOwner, CodexOrigin.Unrelated).Action == RouteAction.DIRECT);
        });
        Test("unavailable provenance denies the selected STRICT flow", () =>
        {
            var engine = new RuleEngine(legacy);
            var route = ProcessRouting.Resolve(Flow, 7, _ => BackendOwner,
                owner => engine.Match(owner, _ => CodexOrigin.Unavailable), []);
            Check(route.Blocked && route.Rule == "CODEX_ORIGIN_UNVERIFIED"
                && route.Action == RouteAction.PROXY && route.FailurePolicy == ProxyFailurePolicy.STRICT_PROXY);
        });
        Test("new exact path takes precedence over compatibility rules", () =>
        {
            var config = Config(Proxy(DesktopOld, 3), Proxy(DesktopNew, 5));
            var engine = new RuleEngine(config);
            Check(IsProxy(engine.Match(DesktopOwner, _ => throw new InvalidOperationException("Exact rule did not win")), 5));
        });
        Test("explicit DIRECT survives desktop Start validation", () =>
        {
            var input = Config(Proxy(BackendOld, 4),
                new ProcessRule { Process = "codex.exe", Path = BackendNew, Action = RouteAction.DIRECT });
            var selected = DesktopRoutingSession.Validate(input);
            var engine = new RuleEngine(selected);
            Check(selected.Rules.Count == 1);
            Check(engine.Match(BackendOwner, _ => throw new InvalidOperationException("DIRECT override did not win")).Action == RouteAction.DIRECT);
        });
        Test("enabled name fallback keeps its original priority behind full path", () =>
        {
            var config = Config(new ProcessRule { Process = "codex.exe", Action = RouteAction.DIRECT }, Proxy(BackendOld, 4));
            Check(IsProxy(Match(config, BackendOwner), 4));
            Check(Match(config, BackendOwner with { Path = @"C:\Other\codex.exe" }).Action == RouteAction.DIRECT);
        });
        Test("disabled and legacy FAIL_OPEN rules do not opt into version matching", () =>
        {
            var disabled = Proxy(BackendOld, 4);
            disabled.Enabled = false;
            var failOpen = Proxy(BackendOld, 0);
            failOpen.FailurePolicy = ProxyFailurePolicy.FAIL_OPEN_DIRECT;
            Check(Match(Config(disabled), BackendOwner).Action == RouteAction.DIRECT);
            Check(Match(Config(failOpen), BackendOwner).Action == RouteAction.DIRECT);
        });
        Test("same-line history is compatible, conflicting lines fail closed", () =>
        {
            var earlier = Backend("fedcba9876543210");
            Check(IsProxy(Match(Config(Proxy(BackendOld, 4), Proxy(earlier, 4)), BackendOwner), 4));
            var conflict = Match(Config(Proxy(BackendOld, 4), Proxy(earlier, 3)), BackendOwner);
            Check(conflict.Blocked && conflict.Rule == "CODEX_VERSION_RULE_CONFLICT");
        });
        Test("unrelated applications preserve their exact and default rules", () =>
        {
            var chrome = new VerifiedProcessIdentity(701, 4100, @"C:\Browsers\chrome.exe");
            var config = Config(Proxy(BackendOld, 4), Proxy(chrome.Path, 6));
            Check(IsProxy(Match(config, chrome), 6));
            Check(Match(config, chrome with { Path = @"C:\Another\chrome.exe" }).Action == RouteAction.DIRECT);
        });
        Test("configured records retain schema, paths, order and lines", () =>
        {
            var before = JsonSerializer.Serialize(legacy);
            var restored = JsonSerializer.Deserialize<RouterConfig>(before)!;
            var selected = DesktopRoutingSession.Validate(restored);
            Check(IsProxy(Match(selected, BackendOwner), 4));
            Check(JsonSerializer.Serialize(restored) == before);
            Check(!JsonSerializer.Serialize(selected).Contains("CodexDirectPaths", StringComparison.Ordinal));
        });
        Test("same PID with changed creation time cannot keep prior proof", () =>
        {
            var reads = 0;
            var rejected = false;
            try
            {
                Native.VerifyIdentity(Flow, _ => BackendOwner.Pid,
                    _ => ++reads == 1 ? BackendOwner : BackendOwner with { CreationTime = 5000 });
            }
            catch (InvalidOperationException) { rejected = true; }
            Check(rejected);
            Check(!CodexRuleIdentity.ParentPredatesChild(5000, BackendOwner.CreationTime));
            Check(!CodexRuleIdentity.ParentPredatesChild(BackendOwner.CreationTime, BackendOwner.CreationTime));
            Check(CodexRuleIdentity.ParentPredatesChild(2000, BackendOwner.CreationTime));
        });
        Test("new connection after process rebuild takes a fresh decision", () =>
        {
            var tracker = new FlowTracker(enforceStrictCapacity: true);
            var engine = new RuleEngine(legacy);
            FlowRoute Decide(VerifiedProcessIdentity owner, CodexOrigin origin) =>
                ProcessRouting.Resolve(Flow, 1, _ => owner, p => engine.Match(p, _ => origin), []);
            var first = tracker.Observe(Flow, true, false, false, 1, () => Decide(BackendOwner, CodexOrigin.Verified), out _);
            tracker.Closed(first);
            var replacement = BackendOwner with { CreationTime = 3100 };
            var next = tracker.Observe(Flow, true, false, false, 2, () => Decide(replacement, CodexOrigin.Unavailable), out _);
            Check(!first.Blocked && next.Blocked && next.OwnerCreationTime == 3100);
        });
        Test("shared flow decision retains strict line for both protocol entry points", () =>
        {
            var engine = new RuleEngine(legacy);
            foreach (uint sequence in new uint[] { 0, 12 }) // UDP, TCP
            {
                var route = ProcessRouting.Resolve(Flow, sequence, _ => BackendOwner,
                    owner => engine.Match(owner, _ => CodexOrigin.Verified), []);
                Check(!route.Blocked && route.Rule == "STRICT_PROXY" && (int)route.Line == 4
                    && route.OwnerCreationTime == BackendOwner.CreationTime);
            }
        });
        Console.WriteLine($"CODEX_RESULT {passed}/{total} | Sockets=NONE | Capture=NONE");
        return passed == total ? 0 : 1;
    }

    // Test executable only. Existing process metadata plus a copied JSON rule
    // file enter the same matcher as TCP/UDP, with no listener or packet I/O.
    public static int Replay(string configPath, string[] pids)
    {
        var store = new ConfigStore(configPath);
        var config = store.Load();
        Check(store.RecoveryMessage is null);
        var snapshot = new RuleSnapshot(DesktopRoutingSession.Validate(config));
        var engine = new RuleEngine(config);
        foreach (var pid in pids)
        {
            var owner = Native.ReadProcessIdentity(int.Parse(pid));
            Check(CodexRuleIdentity.Image(owner.Path) != CodexImage.None);
            var old = engine.Match(owner.Process, owner.Path);
            var route = ProcessRouting.Resolve(Flow, 1, _ => owner, snapshot.Match, []);
            var stale = Native.ReadCodexOrigin(owner with { CreationTime = owner.CreationTime - 1 });
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                owner.Pid, owner.Process, owner.Path, OldDecision = old.Rule,
                NewDecision = route.Rule, Line = (int)route.Line, route.Blocked,
                StaleBirthRejected = stale == CodexOrigin.Unavailable
            }));
            Check(old.Rule == "KNOWN_UNCONFIGURED_DIRECT");
            Check(route.Rule == "STRICT_PROXY" && !route.Blocked && stale == CodexOrigin.Unavailable);
        }
        Console.WriteLine($"CODEX_READ_ONLY_REPLAY {pids.Length}/{pids.Length} | Sockets=NONE | Capture=NONE");
        return 0;
    }
}

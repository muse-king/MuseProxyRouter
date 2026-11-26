using System.Text.Json;
using System.Text.Json.Serialization;
using System.Net;

namespace MuseProxyRouterV2.Core.Capture;

public enum RouteAction { PROXY, DIRECT }
public enum ProxyFailurePolicy { FAIL_OPEN_DIRECT, STRICT_PROXY }
public sealed class ProcessRule
{
    [JsonIgnore] public string Name { get; set; } = "";
    [JsonPropertyName("Name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LegacyName { get => Name.Length > 0 ? Name : null; set { if (value is not null) Name = value; } }
    public bool Enabled { get; set; } = true;
    public string ProcessName { get; set; } = "";
    public string ProcessPath { get; set; } = "";
    public RouteAction Action { get; set; } = RouteAction.PROXY;
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public GatewayLine Line { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ProxyFailurePolicy FailurePolicy { get; set; }
    [JsonIgnore] public string Process { get => ProcessName; set => ProcessName = value; }
    [JsonIgnore] public string Path { get => ProcessPath; set => ProcessPath = value; }
    [JsonPropertyName("Process"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LegacyProcess { get => null; set { if (value is not null) ProcessName = value; } }
    [JsonPropertyName("Path"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LegacyPath { get => null; set { if (value is not null) ProcessPath = value; } }
    // Preserve legacy advanced fields as inert JSON, never as routing inputs.
    [JsonExtensionData] public Dictionary<string, JsonElement>? LegacyFields { get; set; }
    [JsonIgnore] public int Priority => Path.Length > 0 ? 1 : 2;
    [JsonIgnore] public string DisplayName => Name.Length > 0 ? Name : Path.Length > 0 ? "Exact path" : Process;
    [JsonIgnore] public string Status => Enabled ? "Enabled" : "Disabled";
}
public sealed class RouterConfig
{
    // Immutable per-start endpoint map; never persisted or hot-reloaded into capture.
    [JsonIgnore] public Dictionary<GatewayLine,int>? GatewayEndpoints { get; set; }
    [JsonIgnore] internal VerifiedProcessIdentity[] ControlProcesses {get;set;}=[];
    [JsonIgnore] internal Dictionary<GatewayLine,UdpGateway> UdpGateways {get;set;}=[];
    // Desktop capture normally omits DIRECT rules. Retain explicit exceptions
    // so a version match cannot supersede a more specific configured DIRECT.
    [JsonIgnore] internal string[] CodexDirectPaths { get; set; } = [];
    public int Version { get; set; } = 1;
    public string ProxyHost { get; set; } = "192.168.170.134";
    public int ProxyPort { get; set; } = 15236;
    public bool FailOpen { get; set; } = true;
    public bool StartMinimized { get; set; }
    public bool RunAtStartup { get; set; } // reserved; never registers startup tasks
    public List<ProcessRule> Rules { get; set; } = [new() { Process = "ChatGPT.exe" }, new() { Process = "codex.exe" }, new() { Process = "chrome.exe", Action = RouteAction.DIRECT }];
    public void Validate()
    {
        if (Version != 1 || string.IsNullOrWhiteSpace(ProxyHost) || ProxyHost.Any(char.IsWhiteSpace)
            || ProxyHost.IndexOfAny(['/', '\\', '\r', '\n']) >= 0 || ProxyPort is < 1 or > 65535
            || !FailOpen || Rules is null || Rules.Count > 256) throw new InvalidDataException("Invalid configuration; fail-open must remain ON.");
        if (ProxyHost.Contains(':')) throw new InvalidDataException("IPv4-only Router does not support an IPv6 proxy endpoint.");
        var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in Rules)
        {
            if (rule is null || string.IsNullOrWhiteSpace(rule.Process) || rule.Process != System.IO.Path.GetFileName(rule.Process)
                || !rule.Process.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || rule.Process.IndexOfAny(['*', '?']) >= 0
                || (int)rule.Line is <0 or >1000000 || (rule.Line != GatewayLine.Legacy && rule.Action == RouteAction.DIRECT) || !Enum.IsDefined(rule.Action) || !Enum.IsDefined(rule.FailurePolicy) || rule.Path is null || rule.Name is null || rule.Name.Length > 100
                || (rule.Path.Length > 0 && (!System.IO.Path.IsPathFullyQualified(rule.Path)
                    || !string.Equals(System.IO.Path.GetFileName(rule.Path), rule.Process, StringComparison.OrdinalIgnoreCase))))
                throw new InvalidDataException("Rules require an exact exe name and an optional matching absolute path.");
            if (!identities.Add(rule.Process + "|" + (rule.Path.Length == 0 ? "" : System.IO.Path.GetFullPath(rule.Path))))
                throw new InvalidDataException("Duplicate process/path rule; configuration was not applied.");
        }
    }
}
public sealed class ConfigStore(string path)
{
    public static string DefaultPath => System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MuseProxyRouter", "config.json");
    public string? RecoveryMessage { get; private set; }
    public RouterConfig Load()
    {
        RecoveryMessage = null;
        if (!File.Exists(path)) return new();
        try { return Read(path); }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or IOException or UnauthorizedAccessException)
        {
            RecoveryMessage = $"Invalid config ({ex.GetType().Name}); Routing stays OFF.";
            if (File.Exists(path + ".bak"))
                try { var result = Read(path + ".bak"); RecoveryMessage += " Loaded previous backup."; return result; }
                catch (Exception backup) when (backup is JsonException or InvalidDataException or IOException or UnauthorizedAccessException) { RecoveryMessage += " Backup invalid; defaults loaded."; }
            return new();
        }
    }
    private RouterConfig Read(string file)
    {
        var text = File.ReadAllText(file);
        using var json = JsonDocument.Parse(text);
        if (json.RootElement.ValueKind != JsonValueKind.Object || new[] { "Version", "ProxyHost", "ProxyPort", "FailOpen", "Rules" }.Any(name => !json.RootElement.TryGetProperty(name, out _)))
            throw new InvalidDataException("Missing configuration fields");
        var result = JsonSerializer.Deserialize<RouterConfig>(text) ?? throw new InvalidDataException("Empty config");
        if (result.Rules is not null && result.Rules.Any(r => r?.LegacyFields?.Keys.Any(k => k is "TargetHost" or "TargetPort" or "Protocol") == true))
        {
            RecoveryMessage = "v1 process-only: legacy target fields preserved but ignored. Rules apply to all IPv4 TCP destinations; Routing stays OFF.";
            // Former host-specific rules can collapse to the same process/path.
            // Keep first list entry, with the original file left untouched until Save.
            result.Rules = result.Rules.DistinctBy(r => r is null ? "" : r.Process + "|" + r.Path, StringComparer.OrdinalIgnoreCase).ToList();
        }
        if (json.RootElement.TryGetProperty("CaptureIPv6", out _))
            RecoveryMessage = (RecoveryMessage is null ? "" : RecoveryMessage + " ") + "IPv4-only: legacy CaptureIPv6 setting ignored; IPv6 is outside capture. Original file is unchanged until Save. STRICT_PROXY applies only to captured IPv4 TCP.";
        result.Validate(); return result;
    }
    public async Task SaveAsync(RouterConfig config, CancellationToken token = default)
    {
        config.Validate(); Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { await JsonSerializer.SerializeAsync(file, config, new JsonSerializerOptions { WriteIndented = true }, token); await file.FlushAsync(token); file.Flush(true); }
            if (File.Exists(path)) File.Replace(temporary, path, path + ".bak"); else File.Move(temporary, path);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
public sealed record RouteDecision(RouteAction Action, string Rule, ProxyFailurePolicy FailurePolicy = ProxyFailurePolicy.FAIL_OPEN_DIRECT, GatewayLine Line = GatewayLine.Legacy)
{
    internal bool Blocked { get; init; }
}
public sealed class RuleEngine
{
    private readonly ProcessRule[] rules;
    private readonly Dictionary<CodexImage, ProcessRule[]> codexRules;
    private readonly HashSet<string> codexDirectPaths;
    public RuleEngine(RouterConfig config)
    {
        config.Validate();
        rules = config.Rules.Select(r => new ProcessRule { Name = r.Name, Enabled = r.Enabled, Process = r.Process, Path = r.Path, Action = r.Action, FailurePolicy = r.FailurePolicy, Line = r.Line }).OrderBy(r => r.Priority).ToArray();
        codexRules = rules.Where(r => r.Enabled && r.Action == RouteAction.PROXY && r.FailurePolicy == ProxyFailurePolicy.STRICT_PROXY)
            .Select(r => (Image: CodexRuleIdentity.Image(r.Path), Rule: r))
            .Where(entry => entry.Image != CodexImage.None)
            .GroupBy(entry => entry.Image)
            .ToDictionary(group => group.Key, group => group.Select(entry => entry.Rule).ToArray());
        codexDirectPaths = new(config.CodexDirectPaths, StringComparer.OrdinalIgnoreCase);
    }
    // Full path first, then process name; equal priority keeps list order.
    // No network lookup, payload inspection, or host/port decision.
    public RouteDecision Match(string process, string? fullPath)
    {
        var rule = ExactRule(process, fullPath) ?? NameRule(process);
        if (rule is null && fullPath is null && rules.Any(r => r.Enabled && r.Action == RouteAction.PROXY && (r.FailurePolicy == ProxyFailurePolicy.STRICT_PROXY || r.Line != GatewayLine.Legacy) && r.Process.Equals(process, StringComparison.OrdinalIgnoreCase)))
            return new(RouteAction.PROXY, "STRICT_PROXY_OWNER_PATH_UNKNOWN", ProxyFailurePolicy.STRICT_PROXY);
        return Decide(rule);
    }

    internal RouteDecision Match(VerifiedProcessIdentity owner) => Match(owner, Native.ReadCodexOrigin);

    internal RouteDecision Match(VerifiedProcessIdentity owner, Func<VerifiedProcessIdentity, CodexOrigin> verifyOrigin)
    {
        var exact = ExactRule(owner.Process, owner.Path);
        if (exact is not null) return Decide(exact);

        if (codexRules.Count > 0 && codexRules.TryGetValue(CodexRuleIdentity.Image(owner.Path), out var compatible))
        {
            if (codexDirectPaths.Contains(System.IO.Path.GetFullPath(owner.Path)))
                return new(RouteAction.DIRECT, "CODEX_EXPLICIT_DIRECT");

            var origin = verifyOrigin(owner);
            if (origin == CodexOrigin.Unavailable) return Reject("CODEX_ORIGIN_UNVERIFIED");
            if (origin == CodexOrigin.Verified)
            {
                var rule = compatible[0];
                if (compatible.Any(other => other.Line != rule.Line))
                    return Reject("CODEX_VERSION_RULE_CONFLICT");
                return Decide(rule);
            }
        }

        return Decide(NameRule(owner.Process));
    }

    private ProcessRule? ExactRule(string process, string? path) => path is null ? null :
        rules.FirstOrDefault(r => r.Enabled && r.Path.Length > 0
            && r.Process.Equals(process, StringComparison.OrdinalIgnoreCase)
            && string.Equals(System.IO.Path.GetFullPath(r.Path), System.IO.Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase));

    private ProcessRule? NameRule(string process) => rules.FirstOrDefault(r => r.Enabled && r.Path.Length == 0
        && r.Process.Equals(process, StringComparison.OrdinalIgnoreCase));

    private static RouteDecision Decide(ProcessRule? rule) => rule is null
        ? new(RouteAction.DIRECT, "KNOWN_UNCONFIGURED_DIRECT")
        : new(rule.Action, rule.DisplayName, rule.Line == GatewayLine.Legacy ? rule.FailurePolicy : ProxyFailurePolicy.STRICT_PROXY, rule.Line);

    private static RouteDecision Reject(string reason) =>
        new(RouteAction.PROXY, reason, ProxyFailurePolicy.STRICT_PROXY) { Blocked = true };
}
public sealed record ConnectionLog(DateTimeOffset Time, string Process, int Pid, string Destination, int Port, string Rule, string Action, string Result, bool FailOpen)
{
    public override string ToString() => $"{Time:HH:mm:ss} | {Process} | PID {Pid} | {Destination}:{Port} | {Rule} | {Action} | {Result}";
}


namespace MuseProxyRouterV2.Core.Capture;

// Published as one immutable engine. Existing FlowRoute decisions never consult it again.
public sealed class RuleSnapshot
{
    private RuleEngine current;
    public RuleSnapshot(RouterConfig config) => current = new(config);
    public RouteDecision Match(string process, string? path) => Volatile.Read(ref current).Match(process, path);
    internal RouteDecision Match(VerifiedProcessIdentity owner) => Volatile.Read(ref current).Match(owner);
    public void Replace(IEnumerable<ProcessRule> rules)
    {
        var next = new RuleEngine(new RouterConfig { Rules = rules.ToList() });
        Interlocked.Exchange(ref current, next);
    }
}


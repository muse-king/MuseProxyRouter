using System.Net;
using System.Net.NetworkInformation;
namespace MuseProxyRouterV2.Core.Capture;
public readonly record struct FlowKey(IPAddress Local, int LocalPort, IPAddress Remote, int RemotePort);
public sealed record FlowRoute(FlowKey Key, RouteAction Action, string Rule, string Process, int Pid, uint InitialSequence, bool Preexisting)
{ public GatewayLine Line { get; init; } public RouteDecision Decision => new(Action, Rule, FailurePolicy, Line); public long Generation { get; init; } public string ConnectionId { get; init; } = Guid.NewGuid().ToString("N"); public ProxyFailurePolicy FailurePolicy { get; init; } public bool Blocked { get; init; }
  public long OwnerCreationTime {get;init;} public string OwnerPath {get;init;}=""; }
public sealed record FlowStatistics(int ActiveFlows, int ClosingFlows, int TombstoneFlows, int FlowCapacity, int PortMappings, long CapacityFailOpenCount, long PortMappingConflicts, long DirectCount, long ProxyCount, long FailOpenCount, long FlowGCRemovedCount);
// Idle live connections are never expired. OS absence must be observed twice with a grace period.
public sealed class FlowTracker(int capacity = 16384, int tombstoneCapacity = 4096, TimeProvider? clock = null, bool enforceStrictCapacity = false)
{
    private sealed class Entry(FlowRoute route, DateTimeOffset now)
    { public FlowRoute Route = route; public DateTimeOffset Seen = now; public DateTimeOffset? Missing; public int Absences; public bool Closing, Attached, DataSeen; public uint? PreservedSyn; }
    private readonly Dictionary<FlowKey, Entry> flows = [];
    private readonly Dictionary<int, FlowRoute> proxyPorts = [];
    private static int PortKey(FlowKey key) => key.LocalPort;
    private readonly Dictionary<FlowKey, (FlowRoute Route, DateTimeOffset Until)> retired = [];
    private readonly Queue<(FlowKey Key, long Generation, DateTimeOffset Until)> expiry = [];
    private readonly object gate = new();
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private long generation, capacityFails, conflicts, directs, proxies, fails, removed;
    private int closing;
    public void Preserve(IEnumerable<FlowKey> keys,Func<FlowKey,FlowRoute>? classify=null)
    {
        lock (gate) foreach (var key in keys.Where(RoutingBoundary.Supported))
        { if (flows.ContainsKey(key)) continue; if (flows.Count >= capacity) { capacityFails++; fails++; continue; }
          var route=classify?.Invoke(key)??(enforceStrictCapacity?
              new FlowRoute(key,RouteAction.PROXY,"UNKNOWN_REJECTED","unknown",0,0,true){Blocked=true,FailurePolicy=ProxyFailurePolicy.STRICT_PROXY}:
              new(key, RouteAction.DIRECT, "PREEXISTING", "existing", 0, 0, true));
          if(route.Action==RouteAction.PROXY)route=route with {Blocked=true,Rule=route.Blocked?route.Rule:"STRICT_PROXY_PREEXISTING_REJECTED"};
          flows[key] = new(route with {Generation=++generation,Preexisting=true}, time.GetUtcNow()); }
    }
    public static IEnumerable<FlowKey> Snapshot() => IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections()
        .Where(c => c.LocalEndPoint.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && c.RemoteEndPoint.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && c.State is not TcpState.Listen and not TcpState.Closed and not TcpState.TimeWait)
        .Select(c => new FlowKey(c.LocalEndPoint.Address, c.LocalEndPoint.Port, c.RemoteEndPoint.Address, c.RemoteEndPoint.Port)).ToArray();
    public FlowRoute Observe(FlowKey key, bool syn, bool ack, bool rst, uint sequence, Func<FlowRoute> decide, out bool isNew, bool fin = false)
    {
        if (!RoutingBoundary.Supported(key)) throw new NotSupportedException("IPv4 TCP only; unsupported flow was not routed.");
        lock (gate)
        {
            var now = time.GetUtcNow(); isNew = false; FlowRoute? verifiedSyn=null;
            if (flows.TryGetValue(key, out var e))
            {
                var newSyn = syn && !ack && !rst;
                // First snapshot SYN may already be queued: preserve it until ISN change or OS absence proves reuse.
                if (newSyn && e.Route.Preexisting && e.PreservedSyn is null) e.PreservedSyn = sequence;
                var reuse = newSyn && (e.Route.Preexisting ? e.DataSeen || e.PreservedSyn != sequence : e.Route.InitialSequence != sequence);
                if(newSyn && enforceStrictCapacity) {
                    verifiedSyn=decide();
                    reuse |= verifiedSyn.Pid!=e.Route.Pid || verifiedSyn.OwnerCreationTime!=e.Route.OwnerCreationTime ||
                        !string.Equals(verifiedSyn.OwnerPath,e.Route.OwnerPath,StringComparison.OrdinalIgnoreCase) || verifiedSyn.Blocked!=e.Route.Blocked;
                }
                if (!reuse) { if (!syn && !rst) e.DataSeen = true; e.Seen = now; e.Missing = null; e.Absences = 0; if (fin && !e.Closing) { e.Closing = true; closing++; } return e.Route; }
                Retire(e.Route, now);
            }
            if (!syn || ack || rst)
            {
                if (retired.TryGetValue(key, out var old) && old.Until > now && (!enforceStrictCapacity || old.Route.Action==RouteAction.PROXY)) return old.Route;
                var bypass = enforceStrictCapacity?decide():new FlowRoute(key, RouteAction.DIRECT, "UNKNOWN_EXISTING_BYPASS", "existing", 0, 0, true);
                if(bypass.Action==RouteAction.PROXY)bypass=bypass with {Blocked=true,Rule=bypass.Blocked?bypass.Rule:"STRICT_PROXY_MIDSTREAM_REJECTED"};
                bypass=bypass with {Generation=++generation};isNew=true;
                if (flows.Count < capacity) flows[key] = new(bypass, now); return bypass;
            }
            RemoveRetired(key);
            FlowRoute? selected = verifiedSyn;
            if (flows.Count >= capacity && enforceStrictCapacity) selected ??= decide();
            if (flows.Count >= capacity)
            {
                capacityFails++;
                var strict = selected is { Action: RouteAction.PROXY, FailurePolicy: ProxyFailurePolicy.STRICT_PROXY };
                if (!strict) { fails++; directs++; }
                var bypass = (selected ?? new FlowRoute(key, RouteAction.DIRECT, "", "unknown", 0, sequence, false)) with { Generation = ++generation, Action = strict ? RouteAction.PROXY : RouteAction.DIRECT, Blocked = strict, Rule = selected?.Blocked==true?selected.Rule:strict ? "STRICT_PROXY_CAPACITY_REJECTED" : enforceStrictCapacity?selected!.Rule:"FAIL_OPEN_DIRECT_CAPACITY" };
                AddRetired(bypass, now); isNew = true; return bypass;
            }
            var route = (selected??decide()) with { Generation = ++generation };
            if (route.Action == RouteAction.PROXY && !route.Blocked && proxyPorts.TryGetValue(PortKey(key), out var owner))
            {
                if (!flows.TryGetValue(owner.Key, out var active) || active.Route.Generation != owner.Generation) Release(owner);
                else { conflicts++; var strict = route.FailurePolicy == ProxyFailurePolicy.STRICT_PROXY; route = route with { Action = strict ? RouteAction.PROXY : RouteAction.DIRECT, Blocked = strict, Rule = strict ? "STRICT_PROXY_PORT_COLLISION_REJECTED" : "FAIL_OPEN_DIRECT_PORT_COLLISION" }; }
            }
            flows[key] = new(route, now);
            if (route.Action == RouteAction.PROXY && !route.Blocked) { proxyPorts[PortKey(key)] = route; proxies++; } else if (!route.Blocked) directs++;
            if (route.Rule.StartsWith("FAIL_OPEN", StringComparison.Ordinal)) fails++;
            isNew = true; return route;
        }
    }
    public FlowRoute? ByRelayPort(int port)
    { lock (gate) return proxyPorts.TryGetValue(port, out var route) ? ValidMapping(route) : null; }
    public FlowRoute? ByRelayEndpoint(int port, IPAddress local, IPAddress peer)
    {
        if (!RoutingBoundary.Supported(new(local, port, peer, 0))) return null;
        return ByRelayPort(port);
    }
    private FlowRoute? ValidMapping(FlowRoute route)
    {
        if (flows.TryGetValue(route.Key, out var e) && e.Route.Generation == route.Generation) return route;
        return retired.TryGetValue(route.Key, out var old) && old.Route.Generation == route.Generation && old.Until > time.GetUtcNow() ? route : null;
    }
    public bool Attach(FlowRoute route)
    { lock (gate) { if (!flows.TryGetValue(route.Key, out var e) || e.Route.Generation != route.Generation) return false; e.Attached = true; return true; } }
    public bool IsActive(FlowRoute route) { lock (gate) return flows.TryGetValue(route.Key, out var e) && e.Route.Generation == route.Generation; }
    public void Closed(FlowRoute route)
    { lock (gate) if (flows.TryGetValue(route.Key, out var e) && e.Route.Generation == route.Generation) Retire(route, time.GetUtcNow()); }
    private void Release(FlowRoute route)
    { if (proxyPorts.TryGetValue(PortKey(route.Key), out var owner) && owner.Generation == route.Generation) proxyPorts.Remove(PortKey(route.Key)); }
    private void RemoveRetired(FlowKey key) { if (retired.Remove(key, out var old)) Release(old.Route); }
    private void Retire(FlowRoute route, DateTimeOffset now)
    { if (flows.Remove(route.Key, out var old) && old.Closing) closing--; removed++; Release(route); AddRetired(route, now); if (route.Action == RouteAction.PROXY && !route.Blocked && !proxyPorts.ContainsKey(PortKey(route.Key))) proxyPorts[PortKey(route.Key)] = route; }
    private void AddRetired(FlowRoute route, DateTimeOffset now)
    { var until = now + TimeSpan.FromSeconds(2); retired[route.Key] = (route, until); expiry.Enqueue((route.Key, route.Generation, until)); while (expiry.Count > tombstoneCapacity) ExpireOne(); }
    private void ExpireOne()
    { var item = expiry.Dequeue(); if (retired.TryGetValue(item.Key, out var old) && old.Route.Generation == item.Generation) RemoveRetired(item.Key); }
    public IReadOnlyList<FlowRoute> Collect(IReadOnlySet<FlowKey> live)
    {
        lock (gate)
        {
            var now = time.GetUtcNow(); while (expiry.TryPeek(out var item) && item.Until <= now) ExpireOne();
            var orphaned = new List<FlowRoute>();
            foreach (var e in flows.Values.ToArray())
            { if (live.Contains(e.Route.Key)) { e.Missing = null; e.Absences = 0; continue; }
              e.Missing ??= now; e.Absences++;
              if (e.Absences >= 2 && now - e.Missing >= TimeSpan.FromSeconds(60) && now - e.Seen >= TimeSpan.FromSeconds(60)) {
                  if (e.Attached) orphaned.Add(e.Route);
                  Retire(e.Route, now);
              } }
            return orphaned;
        }
    }
    public FlowStatistics Statistics
    { get { lock (gate) return new(flows.Count, closing, retired.Count, capacity, proxyPorts.Count, capacityFails, conflicts, directs, proxies, fails, removed); } }
    // Explicit shutdown only, after capture and relays have stopped; counters remain cumulative.
    public void Reset() { lock (gate) { removed += flows.Count; flows.Clear(); proxyPorts.Clear(); retired.Clear(); expiry.Clear(); closing = 0; } }
}


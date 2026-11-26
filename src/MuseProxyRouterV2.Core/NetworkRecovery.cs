using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MuseProxyRouterV2.Core;
public sealed record NetworkResource(string Kind,string Id,string Value)
{
    public string Key=>Kind+":"+Id;
    public string Fingerprint=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Value)));
}
public sealed record NetworkChange(NetworkResource? Before,NetworkResource After,bool OwnershipVerified);
public sealed record RecoveryManifest(string RunId,int TimeoutSeconds,NetworkResource[] Baseline,NetworkChange[] Changes);
public interface INetworkResourceStore
{
    NetworkResource? Read(string key);
    void Undo(NetworkChange change);
}
public sealed record RollbackResult(string Status,string[] Completed,string[] Errors);
public static class NetworkRollback
{
    public static RollbackResult Execute(RecoveryManifest manifest,INetworkResourceStore store,Action<string,string>? checkpoint=null)
    {
        var completed=new List<string>();var errors=new List<string>();
        var keys=new HashSet<string>(StringComparer.Ordinal);
        if(string.IsNullOrWhiteSpace(manifest.RunId)||manifest.TimeoutSeconds is <1 or >60)
            return new("BLOCKED",[],["INVALID_MANIFEST"]);
        if(manifest.Baseline.Select(x=>x.Key).Distinct().Count()!=manifest.Baseline.Length)
            return new("BLOCKED",[],["DUPLICATE_BASELINE"]);
        // Preflight all resources before changing anything. Never overwrite a shared third-party change.
        foreach(var change in manifest.Changes)
        {
            string key=change.After.Key;
            if(!keys.Add(key)||!change.OwnershipVerified||change.After.Kind is not ("Route" or "Dns" or "Tun"))
                errors.Add("OWNERSHIP_OR_TYPE_UNVERIFIED:"+key);
            var baseline=manifest.Baseline.SingleOrDefault(x=>x.Key==key);
            if(!Same(baseline,change.Before)||change.Before is not null&&change.Before.Key!=key)
                errors.Add("BASELINE_MISMATCH:"+key);
            try{var current=store.Read(key);if(!Same(current,change.Before)&&!Same(current,change.After))errors.Add("SHARED_RESOURCE_CONFLICT:"+key);}
            catch(Exception e){errors.Add("READ_FAILED:"+key+":"+e.GetType().Name);}
        }
        if(errors.Count!=0)return new("BLOCKED",[],errors.ToArray());
        foreach(var change in manifest.Changes.Reverse())
        {
            try
            {
                var current=store.Read(change.After.Key);
                if(Same(current,change.Before)){completed.Add(change.After.Key+":ALREADY_RESTORED");continue;}
                if(!Same(current,change.After)){errors.Add("RESOURCE_CHANGED_DURING_ROLLBACK:"+change.After.Key);break;}
                checkpoint?.Invoke(change.After.Key,"Applying");
                store.Undo(change);
                if(!Same(store.Read(change.After.Key),change.Before))throw new IOException("Postcondition failed");
                checkpoint?.Invoke(change.After.Key,"Verified");
                completed.Add(change.After.Key);
            }
            catch(Exception e){errors.Add("UNDO_FAILED:"+change.After.Key+":"+e.GetType().Name);break;}
        }
        return new(errors.Count==0?"PASS":"PARTIAL",completed.ToArray(),errors.ToArray());
    }
    public static bool Same(NetworkResource? a,NetworkResource? b)=>a is null?b is null:b is not null&&a.Key==b.Key&&a.Fingerprint==b.Fingerprint;
    public static string[] Diff(IEnumerable<NetworkResource> before,IEnumerable<NetworkResource> after)
    {
        var a=before.ToDictionary(x=>x.Key);var b=after.ToDictionary(x=>x.Key);
        return a.Keys.Union(b.Keys).Where(k=>!Same(a.GetValueOrDefault(k),b.GetValueOrDefault(k))).Order().ToArray();
    }
}
public sealed class SimulationResourceStore(IEnumerable<NetworkResource> resources):INetworkResourceStore
{
    private readonly Dictionary<string,NetworkResource> values=resources.ToDictionary(x=>x.Key);
    public string? FailUndoKey{get;set;}
    public NetworkResource? Read(string key)=>values.GetValueOrDefault(key);
    public void Undo(NetworkChange change)
    {
        if(change.After.Key==FailUndoKey)throw new IOException("simulation only");
        if(change.Before is null)values.Remove(change.After.Key);else values[change.After.Key]=change.Before;
    }
    public NetworkResource[] Snapshot()=>values.Values.ToArray();
}
// No live mutation backend is activated in this candidate. Real execution requires separate authorization.
public sealed class ReadOnlyResourceStore(IEnumerable<NetworkResource> resources):INetworkResourceStore
{
    private readonly Dictionary<string,NetworkResource> values=resources.ToDictionary(x=>x.Key);
    public NetworkResource? Read(string key)=>values.GetValueOrDefault(key);
    public void Undo(NetworkChange change)=>throw new InvalidOperationException("真实网络恢复未授权，未修改任何资源。");
}

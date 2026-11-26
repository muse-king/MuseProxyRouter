using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;

namespace MuseProxyRouterV2.Core;

public sealed class RuleMatcher
{
    private readonly HashSet<string> names;
    public RuleMatcher(Configuration c){c.Validate();names=c.Enabled?new(c.ProcessRules.Where(r=>r.Enabled).Select(r=>r.ProcessName),StringComparer.OrdinalIgnoreCase):new(StringComparer.OrdinalIgnoreCase);}
    public bool Matches(string processName)=>names.Contains(processName);
}
public enum ListenerState { Listening, NotListening, Unknown }
public sealed record ListenerResult(ListenerState State,string Detail);
public static class ListenerProbe
{
    public static ListenerResult FromEndpoints(IEnumerable<IPEndPoint> endpoints)=>new(endpoints.Any(p=>p.Port==10808&&(p.Address.Equals(IPAddress.Loopback)||p.Address.Equals(IPAddress.Any)))?ListenerState.Listening:ListenerState.NotListening,"仅验证 IPv4 TCP 监听，不核验服务身份或代理协议");
    public static ListenerResult Read()
    {
        try{return FromEndpoints(IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners());}
        catch(Exception e) when(e is NetworkInformationException or UnauthorizedAccessException){return new(ListenerState.Unknown,e.GetType().Name);}
    }
}
public sealed record MatchedProcess(int Pid,string ProcessName);
public static class ProcessInventory
{
    public static IReadOnlyList<MatchedProcess> Read(Configuration c)
    {
        c.Validate();if(!c.Enabled)return [];var found=new List<MatchedProcess>();
        foreach(var rule in c.ProcessRules.Where(r=>r.Enabled))
        {
            var processes=Process.GetProcessesByName(Path.GetFileNameWithoutExtension(rule.ProcessName));
            foreach(var p in processes)try{found.Add(new(p.Id,p.ProcessName+".exe"));}catch(InvalidOperationException){}finally{p.Dispose();}
        }
        return found.OrderBy(p=>p.ProcessName).ThenBy(p=>p.Pid).ToArray();
    }
}

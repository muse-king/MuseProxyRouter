namespace MuseProxyRouterV2.Core.Capture;

// Shared NETWORK capture is explicit. It does not weaken the exact-fixture entry.
public static class SharedCapture
{
    public const string Filter="ip and not impostor and outbound and not loopback and ((tcp and not fragment) or ip.Protocol == 17)";
    public static void Validate(RouterConfig config)
    {
        config.Validate();
        if(config.ProxyHost!="127.0.0.1"||config.ProxyPort is not (XrayConfiguration.Port or DualLineRouting.DesktopLegacyPort)||config.Rules.Count==0||
            config.Rules.Any(r=>!r.Enabled||r.Action!=RouteAction.PROXY||r.FailurePolicy!=ProxyFailurePolicy.STRICT_PROXY||
                !Path.IsPathFullyQualified(r.ProcessPath)||!Path.GetFileName(r.ProcessPath).Equals(r.ProcessName,StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("共享捕获需要明确的程序绝对路径、Strict Proxy 和本地 Xray。");
    }
    internal static Router Create(RouterConfig config,NetworkDiagnostics diagnostics,Action<ConnectionLog>? log=null)
    {
        Validate(config);CaptureAuthorization.Demand();
        return new Router(config,log??(_=>{}),null,diagnostics,new RouterRuntime(),shared:true);
    }
}

namespace MuseProxyRouterV2.Core.Capture;

// Offline tests inject RouterRuntime. Production needs a scoped, independently validated capability.
public static class CaptureAuthorization
{
    public const ulong NoInstallFlag = 0x0010;
    private static readonly AsyncLocal<Func<bool>?> qualification=new();
    internal static IDisposable Enter(Func<bool> validate)
    {var previous=qualification.Value;qualification.Value=validate;return new Scope(()=>qualification.Value=previous);}
    private sealed class Scope(Action cleanup):IDisposable{public void Dispose()=>cleanup();}
    public static void Demand()
    {
        if(qualification.Value?.Invoke()!=true||!Router.IsAdministrator)
            throw new UnauthorizedAccessException("真实 WinDivert 捕获尚未授权或独立恢复/驱动资格未通过；Routing OFF。");
    }
}

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace MuseProxyRouterV2.Core;

/// <summary>Inspect existing driver; explicit desktop Start may start its verified installed service.</summary>
public static class ExistingCaptureDriver
{
    public static void EnsureStarted()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        if(Ready())return;
        if(!Capture.Router.IsAdministrator)throw new UnauthorizedAccessException("Driver start requires administrator approval.");
        using var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\WinDivert",false);
        var path=key?.GetValue("ImagePath") as string;
        if(path?.StartsWith(@"\??\")==true)path=path[4..];
        if(key?.GetValue("Type") is not int type || type!=1 || path is null || !File.Exists(path) ||
            Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)))!="8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2" ||
            Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory,"WinDivert.dll"))))!="C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2")
            throw new InvalidDataException("Installed WinDivert identity is missing or changed; no installation or replacement was attempted.");
        var manager=OpenSCManager(null,null,1);
        if(manager==IntPtr.Zero)throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
        try {
            var service=OpenService(manager,"WinDivert",0x14); // QUERY_STATUS | START only
            if(service==IntPtr.Zero)throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
            try {
                if(!QueryServiceStatus(service,out var status))throw new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                if(status.State==1 && !StartService(service,0,IntPtr.Zero)) {
                    int error=System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    if(error!=1056)throw new System.ComponentModel.Win32Exception(error);
                }
                var timer=System.Diagnostics.Stopwatch.StartNew();
                while(timer.Elapsed<TimeSpan.FromSeconds(5)) {
                    if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        if(Ready())return;
                    Thread.Sleep(50);
                }
                throw new TimeoutException("Verified WinDivert service did not become ready; Routing remains OFF.");
            } finally {CloseServiceHandle(service);}
        } finally {CloseServiceHandle(manager);}
    }
    public static bool Ready()
    {
        if(!OperatingSystem.IsWindows())return false;
        const string expectedDriver="8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2";
        const string expectedDll="C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2";
        using var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\WinDivert",false);
        string? path=key?.GetValue("ImagePath") as string;
        if(path is null)return false;
        if(path.StartsWith(@"\??\"))path=path[4..];
        if(!File.Exists(path)||Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)))!=expectedDriver)return false;
        var dll=Path.Combine(AppContext.BaseDirectory,"WinDivert.dll");
        if(!File.Exists(dll)||Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(dll)))!=expectedDll)return false;
        var manager=OpenSCManager(null,null,1);if(manager==IntPtr.Zero)return false;
        try {var service=OpenService(manager,"WinDivert",4);if(service==IntPtr.Zero)return false;
            try{return QueryServiceStatus(service,out var status)&&status.State==4;}finally{CloseServiceHandle(service);}}
        finally{CloseServiceHandle(manager);}
    }
    [StructLayout(LayoutKind.Sequential)]private struct Status{public uint Type,State,Accepted,Win32Exit,ServiceExit,Checkpoint,WaitHint;}
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern IntPtr OpenSCManager(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool StartService(IntPtr service,uint count,IntPtr arguments);
    [DllImport("advapi32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool QueryServiceStatus(IntPtr service,out Status status);
    [DllImport("advapi32.dll")][return:MarshalAs(UnmanagedType.Bool)]private static extern bool CloseServiceHandle(IntPtr handle);
}

/// <summary>Keep mutex ownership on one dedicated thread across async start/stop.</summary>
internal sealed class CaptureLease:IDisposable
{
    private readonly ManualResetEvent release=new(false);
    private readonly TaskCompletionSource<bool> ready=new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Thread owner;
    public CaptureLease(string name=@"Global\MuseProxyRouterP0.CaptureLease.v2")
    {
        owner=new Thread(()=>{
            Mutex? mutex=null;bool held=false;
            try {mutex=new Mutex(false,name);try{held=mutex.WaitOne(0);}catch(AbandonedMutexException){held=true;}
                if(!held){ready.TrySetException(new InvalidOperationException("其他 Router 正在持有捕获租约。"));return;}
                ready.TrySetResult(true);release.WaitOne();
            }catch(Exception e){ready.TrySetException(e);}finally{if(held)mutex!.ReleaseMutex();mutex?.Dispose();}
        }){IsBackground=true,Name="MuseV2-CaptureLease"};
        owner.Start();try{ready.Task.GetAwaiter().GetResult();}catch{release.Set();owner.Join(5000);release.Dispose();throw;}
    }
    public void Dispose(){release.Set();if(!owner.Join(5000))throw new TimeoutException("捕获租约尚未释放。");release.Dispose();}
}

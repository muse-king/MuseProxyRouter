using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace MuseProxyRouterV2.Core;

/// <summary>Process ownership only. No network filtering or execution-policy bypass.</summary>
public static class ManagedProcessLifetime
{
    private static readonly object Sync=new();
    // Deliberately retained until OS process teardown. Closing it manually would kill the owner.
    private static IntPtr job;
    public static void EnsureOwnerJob()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        lock(Sync)
        {
            if(job!=IntPtr.Zero)return;
            var name=Path.GetFileName(Environment.ProcessPath);
            if(name is not ("MuseProxyRouterV2.exe" or "MuseProxyRouterV2.Tests.exe"))
                throw new InvalidOperationException("只允许独立V2管理程序加入候选生命周期作业。");
            IntPtr candidate=CreateJobObject(IntPtr.Zero,null);
            if(candidate==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
            bool assigned=false;
            try
            {
                var info=new ExtendedLimits{Basic=new BasicLimits{Flags=0x2000}}; // KILL_ON_JOB_CLOSE
                if(!SetInformationJobObject(candidate,9,ref info,(uint)Marshal.SizeOf<ExtendedLimits>()))throw new Win32Exception(Marshal.GetLastWin32Error());
                using var current=Process.GetCurrentProcess();
                // Children inherit the job at creation: no Start/Assign race window.
                if(!AssignProcessToJobObject(candidate,current.Handle))throw new Win32Exception(Marshal.GetLastWin32Error());
                assigned=true;job=candidate;
            }
            finally{if(!assigned)CloseHandle(candidate);}
        }
    }
    [StructLayout(LayoutKind.Sequential)]private struct BasicLimits
    {public long ProcessTime,JobTime;public uint Flags;public UIntPtr MinWorkingSet,MaxWorkingSet;public uint ActiveProcesses;public UIntPtr Affinity;public uint Priority,Scheduling;}
    [StructLayout(LayoutKind.Sequential)]private struct IoCounters{public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes;}
    [StructLayout(LayoutKind.Sequential)]private struct ExtendedLimits
    {public BasicLimits Basic;public IoCounters Io;public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern IntPtr CreateJobObject(IntPtr attributes,string? name);
    [DllImport("kernel32.dll",SetLastError=true)]private static extern bool SetInformationJobObject(IntPtr job,int type,ref ExtendedLimits info,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]private static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll")]private static extern bool CloseHandle(IntPtr handle);
}

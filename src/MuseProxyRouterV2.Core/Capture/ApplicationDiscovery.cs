using System.Diagnostics;

namespace MuseProxyRouterV2.Core.Capture;

public sealed record DiscoveredApplication(string Name, string Path, int Pid)
{ public string Display => Pid == 0 ? $"{Name} — Installed" : $"{Name} — PID {Pid}"; }
public static class ApplicationDiscovery
{
    public static DiscoveredApplication[] Discover(IEnumerable<DiscoveredApplication>? running = null, IEnumerable<string>? edgeCandidates = null)
    {
        var apps = (running ?? Running()).ToList();
        edgeCandidates ??= new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) }
            .Where(p => p.Length > 0).Select(p => System.IO.Path.Combine(p, "Microsoft", "Edge", "Application", "msedge.exe"));
        foreach (var path in edgeCandidates) if (ValidExecutable(path, "msedge.exe")) apps.Add(new("msedge.exe", System.IO.Path.GetFullPath(path), 0));
        return apps.Where(a => a.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            .GroupBy(a => a.Name + "|" + a.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(a => a.Pid).First())
            .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ThenBy(a => a.Path).ToArray();
    }
    public static bool ValidExecutable(string path, string name) => System.IO.Path.IsPathFullyQualified(path)
        && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && string.Equals(System.IO.Path.GetFileName(path), name, StringComparison.OrdinalIgnoreCase) && File.Exists(path);
    private static IEnumerable<DiscoveredApplication> Running()
    {
        foreach (var process in Process.GetProcesses()) {
            DiscoveredApplication? app = null;
            using (process) try { var path = Native.ProcessPath(process.Id) ?? ""; app = new(path.Length > 0 ? System.IO.Path.GetFileName(path) : process.ProcessName + ".exe", path, process.Id); }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException) { }
            if (app is not null) yield return app;
        }
    }
}

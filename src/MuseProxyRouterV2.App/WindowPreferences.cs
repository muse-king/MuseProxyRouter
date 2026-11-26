using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Runtime.InteropServices;

namespace MuseProxyRouterV2.App;

// UI-only state, separate from routing configuration. No network or Router access.
public sealed record WindowPreferences(double Width, double Height, double Left, double Top);
public sealed class WindowPreferencesStore(string path)
{
    public WindowPreferences? Load()
    {
        try { return File.Exists(path) ? JsonSerializer.Deserialize<WindowPreferences>(File.ReadAllText(path)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { return null; }
    }
    public void Save(WindowPreferences value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var temporary = path + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(value));
        File.Move(temporary, path, true);
    }
}
public static class DesktopWindowPlacement
{
    [StructLayout(LayoutKind.Sequential)] private struct Point { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct NativeRect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct MonitorInfo { public int Size; public NativeRect Monitor, Work; public uint Flags; }
    [DllImport("user32.dll")] private static extern bool GetCursorPos(out Point point);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromPoint(Point point, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr window, uint flags);
    [DllImport("user32.dll")] private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);
    [DllImport("shcore.dll")] private static extern int GetDpiForMonitor(IntPtr monitor, int type, out uint x, out uint y);
    public static Rect WorkArea(Window? window = null)
    {
        var handle = window is null ? IntPtr.Zero : new WindowInteropHelper(window).Handle;
        IntPtr monitor;
        if (handle != IntPtr.Zero) monitor = MonitorFromWindow(handle, 2);
        else if (GetCursorPos(out var point)) monitor = MonitorFromPoint(point, 2);
        else return SystemParameters.WorkArea;
        var info = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
        if (!GetMonitorInfo(monitor, ref info)) return SystemParameters.WorkArea;
        double scaleX = 1, scaleY = 1;
        if (GetDpiForMonitor(monitor, 0, out var x, out var y) == 0) { scaleX = x / 96d; scaleY = y / 96d; }
        return new Rect(info.Work.Left / scaleX, info.Work.Top / scaleY,
            (info.Work.Right - info.Work.Left) / scaleX, (info.Work.Bottom - info.Work.Top) / scaleY);
    }
    public static Rect Resolve(Rect work, WindowPreferences? saved)
    {
        var available = new Rect(work.X + 8, work.Y + 8, Math.Max(1, work.Width - 16), Math.Max(1, work.Height - 16));
        if (saved is not null && new[] { saved.Width, saved.Height, saved.Left, saved.Top }.All(double.IsFinite)
            && saved.Width >= Math.Min(960, available.Width) && saved.Height >= Math.Min(540, available.Height)
            && saved.Width <= available.Width && saved.Height <= available.Height)
        {
            var bounds = new Rect(saved.Left, saved.Top, saved.Width, saved.Height);
            if (available.Contains(bounds)) return bounds;
        }
        var scale = Math.Min(1, Math.Min(available.Width / 1280, available.Height / 720));
        var width = 1280 * scale; var height = 720 * scale;
        return new Rect(work.X + (work.Width - width) / 2, work.Y + (work.Height - height) / 2, width, height);
    }
    public static void Apply(Window window, WindowPreferences? saved = null)
    {
        // Read the window/current-pointer monitor only; never change display settings.
        var work = WorkArea(window);
        var bounds = Resolve(work, saved);
        window.MinWidth = Math.Min(960, bounds.Width); window.MinHeight = Math.Min(540, bounds.Height);
        window.WindowStartupLocation = WindowStartupLocation.Manual;
        window.Width = bounds.Width; window.Height = bounds.Height; window.Left = bounds.Left; window.Top = bounds.Top;
    }
    public static void ConstrainDialog(Window dialog)
    {
        var work = WorkArea(dialog.Owner);
        dialog.MinWidth = Math.Min(700, Math.Max(1, work.Width - 16));
        dialog.MinHeight = Math.Min(430, Math.Max(1, work.Height - 16));
        dialog.Width = Math.Min(780, Math.Max(1, work.Width - 16));
        dialog.Height = Math.Min(480, Math.Max(1, work.Height - 16));
    }
}

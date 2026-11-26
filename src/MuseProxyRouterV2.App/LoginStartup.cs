using Microsoft.Win32;
using System.IO;

namespace MuseProxyRouterV2.App;

// Opt-in, current-user login only. No service/task, elevation or policy changes.
public static class LoginStartup
{
    private const string Key=@"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Name="MuseProxyRouterV2";
    public static bool IsEnabled(){using var k=Registry.CurrentUser.OpenSubKey(Key);return k?.GetValue(Name) is string;}
    public static void SetEnabled(bool enabled)
    {
        if(enabled)
        {
            var exe=Environment.ProcessPath??throw new InvalidOperationException("无法取得本地 EXE 路径。");
            if(!Path.GetFileName(exe).Equals("MuseProxyRouterV2.exe",StringComparison.OrdinalIgnoreCase)||!File.Exists(exe))throw new InvalidOperationException("仅支持正常本地 EXE 登录启动。");
            using var k=Registry.CurrentUser.CreateSubKey(Key);k.SetValue(Name,"\""+exe+"\"",RegistryValueKind.String);
        }
        else{using var k=Registry.CurrentUser.OpenSubKey(Key,true);k?.DeleteValue(Name,false);}
    }
}

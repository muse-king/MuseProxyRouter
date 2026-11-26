using System.Diagnostics;
using System.Net;
namespace MuseProxyRouterV2.Core;
public static class LocalProxyHealth
{
    public static async Task<bool> CheckAsync(CancellationToken token)
    {
        var info=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"curl.exe")){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
        foreach(var a in new[]{"--proxy","http://127.0.0.1:20808","--noproxy","","--silent","--fail","--max-time","6","https://api.ipify.org"})info.ArgumentList.Add(a);
        using var p=Process.Start(info)??throw new IOException("代理探测未启动。");
        var output=p.StandardOutput.ReadToEndAsync();var discarded=p.StandardError.ReadToEndAsync();
        try{await p.WaitForExitAsync(token);return p.ExitCode==0&&IPAddress.TryParse((await output).Trim(),out _);}
        finally{if(!p.HasExited){p.Kill();await p.WaitForExitAsync();}await discarded;}
    }
}

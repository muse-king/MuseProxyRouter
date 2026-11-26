using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
namespace MuseProxyRouterV2.Core;

public static class Phase1BNativeProbe
{
    private static async Task<string> Command(ComponentIdentity identity,string[] args)
    {
        if(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(identity.ExePath)))!=identity.Sha256)throw new InvalidDataException("组件SHA漂移。");
        var info=new ProcessStartInfo(identity.ExePath){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=Path.GetDirectoryName(identity.ExePath)!};
        foreach(var arg in args)info.ArgumentList.Add(arg);
        using var p=Process.Start(info)??throw new IOException("组件未执行。");
        var stdout=p.StandardOutput.ReadToEndAsync();var stderr=p.StandardError.ReadToEndAsync();
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try{await p.WaitForExitAsync(timeout.Token);}finally{if(!p.HasExited){p.Kill();await p.WaitForExitAsync();}}
        string output=await stdout;await stderr;if(p.ExitCode!=0)throw new IOException("只读组件命令失败。");return output;
    }
    public static async Task<Phase1BQualification> Read(Phase1BPlan plan,string directory)
    {
        plan.Validate();Directory.CreateDirectory(directory);var errors=new List<string>();bool allowed=false,readable=false,driver=false;
        try
        {
            string version=await Command(plan.SingBox,["version"]);
            if(!version.Contains("sing-box version 1.14.3",StringComparison.Ordinal))throw new InvalidDataException("仅资格核验的1.14.3版本。");
            var bytes=File.ReadAllBytes(plan.SingBox.ExePath);
            if(!Encoding.UTF8.GetString(bytes).Contains("v0.9.7-0.20261009020158-bca4bf029237",StringComparison.Ordinal))throw new InvalidDataException("TUN依赖不匹配。");
            string config=Path.Combine(directory,"candidate-check.json");
            File.WriteAllText(config,SingBoxConfiguration.Generate(Phase1BPlan.TestConfiguration(),localPort:20808));
            await Command(plan.SingBox,["check","-c",config]); // Parse only; never run the TUN inbound.
            await Command(new(plan.Xray.ExePath,plan.Xray.Sha256),["version"]);
            allowed=true;
            string receipt=Path.Combine(directory,"recovery-readonly.json");
            await Command(plan.Recovery,["--qualify-readonly",receipt]);
            using var doc=JsonDocument.Parse(File.ReadAllBytes(receipt));
            readable=doc.RootElement.GetProperty("InventoryReadable").GetBoolean()&&!doc.RootElement.GetProperty("NetworkMutation").GetBoolean();
            if(OwnedRecoveryEngine.IsAdministrator()&&!doc.RootElement.GetProperty("Administrator").GetBoolean())throw new UnauthorizedAccessException("恢复程序未获得同等级权限。");
        }
        catch(Exception e){errors.Add("EXECUTION:"+e.GetType().Name+"/0x"+e.HResult.ToString("X8"));allowed=false;}
        try
        {
            string script="""
                $ErrorActionPreference='Stop'
                $drivers=@(Get-CimInstance Win32_SystemDriver -Filter "Name LIKE '%wintun%' OR DisplayName LIKE '%wintun%'")
                $packages=@(Get-ChildItem -LiteralPath (Join-Path $env:windir 'System32\DriverStore\FileRepository') -Directory -Filter 'wintun.inf_*')
                $cats=@($packages|ForEach-Object {Get-ChildItem -LiteralPath $_.FullName -Filter '*.cat'}|ForEach-Object {$s=Get-AuthenticodeSignature -LiteralPath $_.FullName;@{Path=$_.FullName;Signature=$s.Status.ToString()}})
                $sys=Join-Path $env:windir 'System32\drivers\wintun.sys'
                @{Services=@($drivers|Select-Object Name,State,PathName);Packages=@($packages|ForEach-Object {$_.FullName});Catalogs=$cats;SystemDriverFile=(Test-Path -LiteralPath $sys)}|ConvertTo-Json -Depth 5 -Compress
                """;
            string data=WindowsRecoveryCommands.Run(script);File.WriteAllText(Path.Combine(directory,"driver-readonly.json"),data);
            using var d=JsonDocument.Parse(data);var r=d.RootElement;
            driver=r.GetProperty("Services").GetArrayLength()>0&&r.GetProperty("Packages").GetArrayLength()>0&&r.GetProperty("SystemDriverFile").GetBoolean()&&
                r.GetProperty("Catalogs").EnumerateArray().Any(x=>x.GetProperty("Signature").GetString()=="Valid");
            if(!driver)errors.Add("INSTALLED_SIGNED_WINTUN_NOT_CONFIRMED_DLL_IS_NOT_INSTALLATION");
        }
        catch(Exception e){errors.Add("DRIVER_READ:"+e.GetType().Name);}
        return new(OwnedRecoveryEngine.IsAdministrator(),allowed,readable,driver,XrayConfiguration.PortFree(),errors.ToArray());
    }
}

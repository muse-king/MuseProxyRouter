using System.Diagnostics;
using System.Text.Json;

namespace MuseProxyRouterV2.Core;
public sealed record WindowsResourceClaim(string RunId,string Key,Guid InterfaceGuid,int InterfaceIndex,string InterfaceName,string PnpInstanceId,
    string? DestinationPrefix=null,string? NextHop=null,string PolicyStore="ActiveStore");
public interface IWindowsRecoveryCommands
{
    NetworkResource? Read(WindowsResourceClaim claim,string kind);
    void Execute(string command);
}
/// <summary>Real Windows command backend. No elevation or implicit mutation permission.</summary>
public sealed class WindowsResourceStore(string runId,IReadOnlyDictionary<string,WindowsResourceClaim> claims,IWindowsRecoveryCommands commands,bool mutationsAuthorized=false):INetworkResourceStore
{
    private WindowsResourceClaim Claim(string key)
    {
        if(!claims.TryGetValue(key,out var c)||c.RunId!=runId||c.Key!=key||c.InterfaceGuid==Guid.Empty||c.InterfaceIndex<=0)
            throw new InvalidDataException("资源归属证据不完整。");
        return c;
    }
    public NetworkResource? Read(string key)=>commands.Read(Claim(key),key.Split(':')[0]);
    public void Undo(NetworkChange change)
    {
        if(!mutationsAuthorized)throw new UnauthorizedAccessException("真实网络修改未授权。");
        var claim=Claim(change.After.Key);
        if(!change.OwnershipVerified||!NetworkRollback.Same(Read(change.After.Key),change.After))throw new InvalidDataException("资源已改变。");
        commands.Execute(WindowsRecoveryPlan.Build(claim,change));
        if(!NetworkRollback.Same(Read(change.After.Key),change.Before))throw new IOException("命令执行后状态未恢复。");
    }
}
public static class WindowsRecoveryPlan
{
    private static string Quote(string text)=>"'"+text.Replace("'","''")+"'";
    public static string Build(WindowsResourceClaim claim,NetworkChange change)
    {
        if(claim.Key!=change.After.Key||!change.OwnershipVerified||claim.InterfaceGuid==Guid.Empty||claim.InterfaceIndex<=0||
            change.Before is not null&&change.Before.Key!=change.After.Key)throw new InvalidDataException("撤销操作与资源身份不一致。");
        string guard="$ErrorActionPreference='Stop'; $a=@(Get-NetAdapter -IncludeHidden | Where-Object {[guid]$_.InterfaceGuid -eq [guid]"+Quote(claim.InterfaceGuid.ToString())+"}); if($a.Count -ne 1 -or $a[0].InterfaceIndex -ne "+claim.InterfaceIndex+" -or $a[0].Name -ne "+Quote(claim.InterfaceName)+" -or $a[0].PnPDeviceID -ne "+Quote(claim.PnpInstanceId)+") {throw 'Interface identity changed'}; ";
        switch(change.After.Kind)
        {
            case "Route":
            {
                if(claim.DestinationPrefix is null||claim.NextHop is null||claim.PolicyStore is not ("ActiveStore" or "PersistentStore"))throw new InvalidDataException("路由身份缺失。");
                string selector="Get-NetRoute -InterfaceIndex "+claim.InterfaceIndex+" -DestinationPrefix "+Quote(claim.DestinationPrefix)+" -PolicyStore "+Quote(claim.PolicyStore)+" | Where-Object {$_.NextHop -eq "+Quote(claim.NextHop)+"}";
                using var actual=JsonDocument.Parse(change.After.Value);
                string select=guard+"$r=@("+selector+"); if($r.Count -ne 1 -or [uint32]$r[0].RouteMetric -ne "+actual.RootElement.GetProperty("Metric").GetUInt32()+"){throw 'Route identity ambiguous or changed'}; ";
                if(change.Before is null)return select+"$r[0] | Remove-NetRoute -Confirm:$false";
                using(var old=JsonDocument.Parse(change.Before.Value))
                    return select+"$r[0] | Set-NetRoute -RouteMetric "+old.RootElement.GetProperty("Metric").GetUInt32();
            }
            case "Dns":
                if(change.Before is null)throw new InvalidDataException("DNS必须有原始模式。");
                using(var old=JsonDocument.Parse(change.Before.Value))
                {
                    string mode=old.RootElement.GetProperty("Mode").GetString()!;
                    string dns=guard+"$d=@(Get-DnsClientServerAddress -InterfaceIndex "+claim.InterfaceIndex+" -AddressFamily IPv4); if($d.Count -ne 1){throw 'DNS identity ambiguous'}; ";
                    if(mode=="Automatic")return dns+"$d[0] | Set-DnsClientServerAddress -ResetServerAddresses";
                    if(mode!="Static")throw new InvalidDataException("原DNS模式未知。");
                    var servers=old.RootElement.GetProperty("Servers").EnumerateArray().Select(x=>x.GetString()!).ToArray();
                    if(servers.Length==0||servers.Any(x=>!System.Net.IPAddress.TryParse(x,out _)))throw new InvalidDataException("DNS地址无效。");
                    return dns+"$d[0] | Set-DnsClientServerAddress -ServerAddresses @("+string.Join(',',servers.Select(Quote))+")";
                }
            case "Tun":
                if(change.Before is not null||!claim.InterfaceName.Equals("MuseV2-"+claim.RunId,StringComparison.Ordinal)||!claim.PnpInstanceId.StartsWith("SWD\\",StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("只能移除本实例新建且精确确认的虚拟设备。");
                return guard+"if($a[0].Name -ne "+Quote(claim.InterfaceName)+" -or $a[0].PnPDeviceID -ne "+Quote(claim.PnpInstanceId)+") {throw 'Device ownership changed'}; & (Join-Path $env:windir 'System32\\pnputil.exe') /remove-device "+Quote(claim.PnpInstanceId)+"; if($LASTEXITCODE -ne 0){throw 'Owned device removal failed'}";
            default:throw new InvalidDataException("不支持的恢复类型。");
        }
    }
}
public sealed class WindowsRecoveryCommands(bool mutationsAuthorized=false): IWindowsRecoveryCommands
{
    internal static string Run(string script,int timeoutMilliseconds=10000)
    {
        var info=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"WindowsPowerShell","v1.0","powershell.exe")){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
        foreach(var arg in new[]{"-NoProfile","-NonInteractive","-EncodedCommand",Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes("$ProgressPreference='SilentlyContinue'; "+script))})info.ArgumentList.Add(arg);
        using var process=Process.Start(info)??throw new IOException("Windows恢复命令未执行。");
        var output=process.StandardOutput.ReadToEndAsync();var discarded=process.StandardError.ReadToEndAsync();
        if(!process.WaitForExit(timeoutMilliseconds)){process.Kill();throw new TimeoutException("恢复命令超时，状态需重新核验。");}
        var error=discarded.GetAwaiter().GetResult();if(process.ExitCode!=0)throw new IOException("Windows恢复操作失败："+error);return output.GetAwaiter().GetResult().Trim();
    }
    public void Execute(string command){if(!mutationsAuthorized)throw new UnauthorizedAccessException("Windows网络修改未授权。");Run(command);}
    public static int QueryParent(int pid)
    {
        return Convert.ToInt32(ProcessProperty(pid,"ParentProcessId"));
    }
    internal static object ProcessProperty(int pid,string property)
    {
        if(!OperatingSystem.IsWindows()||pid<=0||property is not ("ParentProcessId" or "CommandLine"))throw new InvalidDataException();
        // Query the same local WMI provider in-process. Repeated PowerShell cold
        // starts used to consume the entire bounded capture qualification window.
        object? locator=null,service=null,row=null,properties=null,item=null;
        try
        {
            locator=Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator")!);
            service=((dynamic)locator!).ConnectServer(".",@"root\cimv2");
            row=((dynamic)service!).Get("Win32_Process.Handle='"+pid+"'");
            properties=((dynamic)row).Properties_;item=((dynamic)properties).Item(property);
            object? value=((dynamic)item).Value;
            if(value is null)throw new InvalidDataException("进程元数据缺失。");
            return value;
        }
        finally{Release(item);Release(properties);Release(row);Release(service);Release(locator);}
        static void Release(object? value){if(value is not null&&System.Runtime.InteropServices.Marshal.IsComObject(value))System.Runtime.InteropServices.Marshal.FinalReleaseComObject(value);}
    }
    public NetworkResource? Read(WindowsResourceClaim c,string kind)
    {
        string guid=c.InterfaceGuid.ToString();
        string script="$ErrorActionPreference='Stop'; $a=@(Get-NetAdapter -IncludeHidden | Where-Object {[guid]$_.InterfaceGuid -eq [guid]'"+guid+"'}); if($a.Count -eq 0){return}; if($a.Count -ne 1 -or $a[0].InterfaceIndex -ne "+c.InterfaceIndex+"){throw 'Identity conflict'}; ";
        static string Q(string s)=>"'"+s.Replace("'","''")+"'";
        switch(kind)
        {
            case "Route":
                script+="$r=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore "+Q(c.PolicyStore)+" | Where-Object {$_.InterfaceIndex -eq "+c.InterfaceIndex+" -and $_.DestinationPrefix -eq "+Q(c.DestinationPrefix??throw new InvalidDataException())+" -and $_.NextHop -eq "+Q(c.NextHop??throw new InvalidDataException())+"}); if($r.Count -eq 0){return}; if($r.Count -ne 1){throw 'Ambiguous route'}; [ordered]@{Metric=[uint32]$r[0].RouteMetric}|ConvertTo-Json -Compress";break;
            case "Dns":
                script+="$v=(Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{"+guid+"}' -ErrorAction Stop).NameServer; if([string]::IsNullOrWhiteSpace($v)){[ordered]@{Mode='Automatic';Servers=@()}|ConvertTo-Json -Compress}else{[ordered]@{Mode='Static';Servers=@($v -split '[, ;]+' | Where-Object {$_})}|ConvertTo-Json -Compress}";break;
            case "Tun":script+="if($a[0].PnPDeviceID -ne "+Q(c.PnpInstanceId)+"){throw 'Device changed'}; [ordered]@{Name=[string]$a[0].Name;PnpInstanceId=[string]$a[0].PnPDeviceID}|ConvertTo-Json -Compress";break;
            default:throw new InvalidDataException();
        }
        string result=Run(script);return result.Length==0?null:new(kind,c.Key[(c.Key.IndexOf(':')+1)..],result);
    }
}

/// <summary>Read-only Windows inventory. Values use the exact recovery-backend canonical schema.</summary>
public sealed class WindowsSessionObserver:IWindowsSessionObserver
{
    public WindowsObservation Capture(string runId)
    {
        if(!Guid.TryParseExact(runId,"N",out _))throw new InvalidDataException();
        string script="""
            $ErrorActionPreference='Stop'
            $resources=[System.Collections.Generic.List[object]]::new()
            $claims=[System.Collections.Generic.List[object]]::new()
            $run='RUN_ID_PLACEHOLDER'
            $allRoutes=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore)
            foreach($a in @(Get-NetAdapter -IncludeHidden)) {
                $guid=([guid]$a.InterfaceGuid).ToString()
                $index=[int]$a.InterfaceIndex
                $pnp=[string]$a.PnPDeviceID
                $name=[string]$a.Name
                $id=$guid
                $key='Tun:'+$id
                $value=[ordered]@{Name=$name;PnpInstanceId=$pnp}|ConvertTo-Json -Compress
                $resources.Add(@{Kind='Tun';Id=$id;Value=$value})
                $claims.Add(@{RunId=$run;Key=$key;InterfaceGuid=$guid;InterfaceIndex=$index;InterfaceName=$name;PnpInstanceId=$pnp;PolicyStore='ActiveStore'})
                foreach($r in @($allRoutes | Where-Object {$_.InterfaceIndex -eq $index})) {
                    $id=$guid+'|'+$r.DestinationPrefix+'|'+$r.NextHop+'|ActiveStore'
                    $resources.Add(@{Kind='Route';Id=$id;Value=([ordered]@{Metric=[uint32]$r.RouteMetric}|ConvertTo-Json -Compress)})
                    $claims.Add(@{RunId=$run;Key=('Route:'+$id);InterfaceGuid=$guid;InterfaceIndex=$index;InterfaceName=$name;PnpInstanceId=$pnp;DestinationPrefix=[string]$r.DestinationPrefix;NextHop=[string]$r.NextHop;PolicyStore='ActiveStore'})
                }
                $dnsPath='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{'+$guid+'}'
                if(Test-Path -LiteralPath $dnsPath) {
                    $v=(Get-ItemProperty -LiteralPath $dnsPath).NameServer
                    if([string]::IsNullOrWhiteSpace($v)){$d=[ordered]@{Mode='Automatic';Servers=@()}}
                    else{$d=[ordered]@{Mode='Static';Servers=@($v -split '[, ;]+'|Where-Object {$_})}}
                    $resources.Add(@{Kind='Dns';Id=$guid;Value=($d|ConvertTo-Json -Compress)})
                    $claims.Add(@{RunId=$run;Key=('Dns:'+$guid);InterfaceGuid=$guid;InterfaceIndex=$index;InterfaceName=$name;PnpInstanceId=$pnp;PolicyStore='ActiveStore'})
                }
            }
            @{Resources=@($resources);Claims=@($claims)}|ConvertTo-Json -Depth 6 -Compress
            """;
        // Cold Windows PowerShell/CIM inventory can exceed ten seconds. Only this
        // read-only preflight gets a longer bound; mutation and watchdog limits stay unchanged.
        return JsonSerializer.Deserialize<WindowsObservation>(WindowsRecoveryCommands.Run(script.Replace("RUN_ID_PLACEHOLDER",runId),30000))??throw new InvalidDataException();
    }
}


param([Parameter(Mandatory=$true)][string]$OutputPath)
$ErrorActionPreference='Stop'
$snapshot=[ordered]@{
 Time=(Get-Date -Format o)
 Routes=@(Get-NetRoute|Select-Object DestinationPrefix,NextHop,InterfaceIndex,RouteMetric,PolicyStore)
 Dns=@(Get-DnsClientServerAddress|Select-Object InterfaceIndex,AddressFamily,ServerAddresses)
 Adapters=@(Get-NetAdapter|Select-Object InterfaceIndex,InterfaceGuid,Name,Status,InterfaceDescription)
 Proxy=(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'|Select-Object ProxyEnable,ProxyServer,AutoConfigURL)
}
$snapshot|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $OutputPath -Encoding utf8

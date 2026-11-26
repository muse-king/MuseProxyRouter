param([ValidateSet('Debug','Release')][string]$Configuration='Debug')
$ErrorActionPreference='Stop'
Push-Location -LiteralPath $PSScriptRoot
try{& dotnet run --project src\MuseProxyRouterV2.App\MuseProxyRouterV2.App.csproj -c $Configuration;exit $LASTEXITCODE}finally{Pop-Location}

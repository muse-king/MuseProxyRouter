param([ValidateSet('Debug','Release')][string]$Configuration='Debug')
$ErrorActionPreference='Stop'
Push-Location -LiteralPath $PSScriptRoot
try{& dotnet run --project src\MuseProxyRouter.App\MuseProxyRouter.App.csproj -c $Configuration;exit $LASTEXITCODE}finally{Pop-Location}

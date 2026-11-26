param([Parameter(Mandatory=$true)][string]$DriverPath,[Parameter(Mandatory=$true)][string]$DllPath,[Parameter(Mandatory=$true)][string]$Receipt,[switch]$Rollback)
$ErrorActionPreference='Stop'
$r=[ordered]@{Status='BLOCKED';CaptureFilter='false';BusinessTrafficCaptured=$false;CreatedService=$false}
$created=$false
function CheckFile([string]$path,[string]$hash){if((Get-FileHash -LiteralPath $path).Hash -ne $hash){throw 'COMPONENT_HASH_MISMATCH'}}
try {
 if(!([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'ADMIN_REQUIRED'}
 $DriverPath=[IO.Path]::GetFullPath($DriverPath);$DllPath=[IO.Path]::GetFullPath($DllPath)
 CheckFile $DriverPath '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'
 CheckFile $DllPath 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'
 if((Get-AuthenticodeSignature -LiteralPath $DriverPath).Status -ne 'Valid'){throw 'DRIVER_SIGNATURE_INVALID'}
 $key='HKLM:\SYSTEM\CurrentControlSet\Services\WinDivert'
 if($Rollback){
  $old=Get-Content -LiteralPath $Receipt -Raw|ConvertFrom-Json
  if(!$old.CreatedService -or $old.DriverPath -ine $DriverPath){throw 'ROLLBACK_OWNERSHIP_MISMATCH'}
  if(Test-Path $key){$actual=(Get-ItemProperty $key).ImagePath;if($actual.StartsWith('\??\')){$actual=$actual.Substring(4)};if($actual.Trim('"') -ine $DriverPath){throw 'SERVICE_PATH_MISMATCH'}
   $svc=Get-Service WinDivert;if($svc.Status -eq 'Running'){Stop-Service WinDivert -ErrorAction Stop}
   & sc.exe delete WinDivert|Out-Null;if($LASTEXITCODE){throw 'DELETE_FAILED'}
  }
  $r.Status='ROLLED_BACK';$r.ServiceAbsent=!(Test-Path $key)
 } else {
  if(Test-Path $Receipt){throw 'RECEIPT_EXISTS'}
  if(Test-Path $key){throw 'SERVICE_ALREADY_EXISTS'}
  & sc.exe create WinDivert type= kernel start= demand binPath= $DriverPath|Out-Null;if($LASTEXITCODE){throw 'SERVICE_CREATE_FAILED'}
  $created=$true;$r.CreatedService=$true;$r.DriverPath=$DriverPath
  Start-Service WinDivert
  Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;
public static class MuseDriverProbe {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] public static extern IntPtr LoadLibrary(string path);
 [DllImport("WinDivert.dll",CharSet=CharSet.Ansi,SetLastError=true)] public static extern IntPtr WinDivertOpen(string filter,int layer,short priority,ulong flags);
 [DllImport("WinDivert.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] public static extern bool WinDivertClose(IntPtr handle);
}
'@
  if([MuseDriverProbe]::LoadLibrary($DllPath) -eq [IntPtr]::Zero){throw 'DLL_LOAD_FAILED'}
  $h=[MuseDriverProbe]::WinDivertOpen('false',0,123,0x10)
  if($h -eq [IntPtr]::Zero -or $h -eq [IntPtr]::new(-1)){$r.NativeError=[Runtime.InteropServices.Marshal]::GetLastWin32Error();throw 'OPEN_FALSE_FAILED'}
  if(![MuseDriverProbe]::WinDivertClose($h)){throw 'CLOSE_FAILED'}
  $r.Status='PASS';$r.NativeOpenClose=$true;$r.ServiceState=[string](Get-Service WinDivert).Status
 }
}catch{
 $r.ErrorType=$_.Exception.GetType().Name;$r.ErrorCode=$_.Exception.HResult;$r.Message=$_.Exception.Message
 if($created){try{if((Get-Service WinDivert).Status -eq 'Running'){Stop-Service WinDivert}; & sc.exe delete WinDivert|Out-Null;$r.AutomaticRollback=!(Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDivert')}catch{$r.AutomaticRollback=$false}}
}finally{
 $resultPath=if($Rollback){$Receipt+'.rollback.json'}else{$Receipt}
 [IO.File]::WriteAllText($resultPath,($r|ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
}
if($r.Status -notin @('PASS','ROLLED_BACK')){exit 1}

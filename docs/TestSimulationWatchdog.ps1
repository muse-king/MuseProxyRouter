param([string]$ProjectRoot,[string]$ArtifactDirectory='failure-recovery-development-20261013')
$ErrorActionPreference='Stop'
$exe=Join-Path $ProjectRoot ('artifacts/'+$ArtifactDirectory+'/bin/MuseProxyRouterV2.Recovery/release/MuseProxyRouterV2.Recovery.exe')
$testExe=Join-Path $ProjectRoot ('artifacts/'+$ArtifactDirectory+'/bin/MuseProxyRouterV2.Tests/release/MuseProxyRouterV2.Tests.exe')
$results=[Collections.Generic.List[object]]::new()
foreach($mode in @('Timeout','ProcessExit','WorkerCrash')){
 $name='MuseV2-Simulation-'+[Guid]::NewGuid().ToString('N')
 $created=$false;$dummy=$null;$folder=$null;$running=$null
 $result=[ordered]@{Mode=$mode;TaskName=$name;Registered=$false;Ready=$false;NetworkMutation=$false;TaskDeleted=$false}
 try{
  $runId=[Guid]::NewGuid().ToString('N')
  $manifest=Join-Path $ProjectRoot ('artifacts/watchdog-'+$mode+'-'+$runId+'.json')
  $receipt=Join-Path $ProjectRoot ('artifacts/watchdog-'+$mode+'-'+$runId+'-receipt.json')
  $result.Manifest=$manifest;$result.Receipt=$receipt
  $watched=$null
  if($mode -eq 'ProcessExit'){
   $si=[Diagnostics.ProcessStartInfo]::new($testExe);$si.UseShellExecute=$false;$si.ArgumentList.Add('--lifetime-child')
   $dummy=[Diagnostics.Process]::Start($si);$watched=@{Pid=$dummy.Id;StartUtcTicks=$dummy.StartTime.ToUniversalTime().Ticks}
  }
  $resource=@{Kind='Route';Id='simulated-test-only';Value='never-created-in-Windows'}
  @{Manifest=@{RunId=$runId;TimeoutSeconds=5;Baseline=@();Changes=@(@{Before=$null;After=$resource;OwnershipVerified=$true})};Current=@($resource);FailUndoKey=$null;Watched=$watched}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $manifest -Encoding utf8
  $service=New-Object -ComObject 'Schedule.Service';$service.Connect();$folder=$service.GetFolder('\');$definition=$service.NewTask(0)
  $definition.RegistrationInfo.Description='Muse V2 temporary SIMULATION ONLY watchdog; no network operations'
  $definition.Principal.UserId=[Security.Principal.WindowsIdentity]::GetCurrent().Name
  $definition.Principal.LogonType=3;$definition.Principal.RunLevel=0
  $definition.Settings.Enabled=$true;$definition.Settings.DisallowStartIfOnBatteries=$false;$definition.Settings.StopIfGoingOnBatteries=$false;$definition.Settings.ExecutionTimeLimit='PT90S'
  $action=$definition.Actions.Create(0);$action.Path=$exe;$action.WorkingDirectory=Split-Path $exe
  $action.Arguments='--simulate "'+$manifest+'" "'+$receipt+'"'
  $task=$folder.RegisterTaskDefinition($name,$definition,6,$definition.Principal.UserId,$null,3,$null)
  $created=$true;$result.Registered=$true
  $running=$task.Run($null)
  $end=(Get-Date).AddSeconds(12)
  while(-not (Test-Path -LiteralPath ($receipt+'.ready.json')) -and (Get-Date) -lt $end){Start-Sleep -Milliseconds 100}
  if(-not (Test-Path -LiteralPath ($receipt+'.ready.json'))){throw 'Independent recovery did not signal readiness'}
  $ready=Get-Content -LiteralPath ($receipt+'.ready.json') -Raw|ConvertFrom-Json
  $result.Ready=$true;$result.RecoveryPID=$ready.Pid;$result.RunIdMatched=($ready.RunId -eq $runId)
  if(-not $result.RunIdMatched){throw 'Stale readiness receipt; no test activation allowed'}
  $process=Get-CimInstance Win32_Process -Filter ('ProcessId='+$ready.Pid) -ErrorAction SilentlyContinue
  $result.RecoveryParentPID=$process.ParentProcessId;$result.RegistrarPID=$PID
  if($mode -eq 'WorkerCrash'){
   $running.Stop()
   Start-Sleep -Milliseconds 500
   $result.Trigger='RecoveryWorkerUnavailable'
   $result.WorkerFailureDetected=($task.State -ne 4)
   $result.NoFalseSuccess=(-not (Test-Path -LiteralPath $receipt))
   $result.Rollback='BLOCKED'
  }else{
  if($dummy){$dummy.Kill();$dummy.WaitForExit(3000)|Out-Null}
  while(-not (Test-Path -LiteralPath $receipt) -and (Get-Date) -lt $end){Start-Sleep -Milliseconds 100}
  if(-not (Test-Path -LiteralPath $receipt)){throw 'Simulation watchdog did not complete'}
  $output=Get-Content -LiteralPath $receipt -Raw|ConvertFrom-Json
  $result.Trigger=$output.Trigger;$result.Rollback=$output.Result.Status;$result.FinalResourceCount=@($output.FinalState).Count
  }
 }catch{$result.ErrorType=$_.Exception.GetType().Name;$result.Code=$_.Exception.HResult;$result.Error=$_.Exception.Message}
 finally{
  if($dummy -and -not $dummy.HasExited){$dummy.Kill();$dummy.WaitForExit(3000)|Out-Null}
  if($dummy){$dummy.Dispose()}
  if($created){try{$folder.GetTask($name).Stop(0);$folder.DeleteTask($name,0);$result.TaskDeleted=$true}catch{$result.CleanupError=$_.Exception.GetType().Name}}
 }
 $results.Add([pscustomobject]$result)
}
$results|ConvertTo-Json -Depth 6|Tee-Object -FilePath (Join-Path $ProjectRoot 'artifacts/watchdog-scheduler-tests.json')



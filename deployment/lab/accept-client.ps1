#Requires -RunAsAdministrator
param([switch]$RestartTest)
$ErrorActionPreference='Stop'
if(!(Test-Path HKLM:\SOFTWARE\ObservatoryLab22)){throw 'Only for dedicated lab installations'}
$state='Registry::HKEY_USERS\S-1-5-19\Software\AIObservatory'
$base='HKLM:\SOFTWARE\AIObservatory'
$service=Get-Service AIObservatory
if($service.Status -ne 'Running' -or (Get-CimInstance Win32_Service -Filter "Name='AIObservatory'").StartName -ne 'NT AUTHORITY\LocalService'){throw 'Service configuration'}
$before=(Get-ItemProperty $state).Handle
if(!$before){throw 'Missing grant handle'}
if($RestartTest){
 foreach($i in 1..10){
  Stop-Service AIObservatory
  $service.WaitForStatus('Stopped',[timespan]::FromSeconds(30))
  Start-Service AIObservatory
  $service.WaitForStatus('Running',[timespan]::FromSeconds(30))
 }
}
$id=(Get-CimInstance Win32_Service -Filter "Name='AIObservatory'").ProcessId
$proc=Get-Process -Id $id
$start=$proc.TotalProcessorTime
$timer=[Diagnostics.Stopwatch]::StartNew()
$nonce=[guid]::NewGuid().ToString()
New-ItemProperty $base -Name Request -Value $nonce -PropertyType String -Force | Out-Null
while((Get-ItemProperty $state).Done -ne $nonce){
 if($timer.Elapsed.TotalSeconds -gt 45){throw 'Immediate collection timeout'}
 Start-Sleep -Milliseconds 250
}
if((Get-ItemProperty $state).Handle -ne $before -or $proc.HasExited){throw 'Identity or process changed'}
$proc.Refresh()
[pscustomobject]@{WallMs=$timer.ElapsedMilliseconds;CpuMs=($proc.TotalProcessorTime-$start).TotalMilliseconds;RSS=$proc.WorkingSet64;QueueBytes=(Get-ItemProperty $state).Queue.Length}

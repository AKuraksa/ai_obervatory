#Requires -RunAsAdministrator
param([switch]$DisposableVM,[Parameter(Mandatory)][string]$Msi,[Parameter(Mandatory)][string]$Digest)
$ErrorActionPreference='Stop'
if(!$DisposableVM -or (Get-Service AIObservatory -ErrorAction SilentlyContinue) -or (Test-Path 'HKLM:\SOFTWARE\AIObservatory')){throw 'Clean disposable VM required'}
$file=(Resolve-Path -LiteralPath $Msi).Path
if((Get-FileHash -LiteralPath $file).Hash -ne $Digest){throw 'Digest mismatch'}
function Invoke-LabMsi([string]$Mode){
 $p=Start-Process msiexec.exe -ArgumentList "$Mode `"$file`" /qn /norestart" -WindowStyle Hidden -Wait -PassThru
 if($p.ExitCode -ne 0){throw "MSI result $($p.ExitCode)"}
}
foreach($action in '/i','/i','/fa'){
 Invoke-LabMsi $action
 $service=Get-CimInstance -Query "SELECT State,StartName,StartMode FROM Win32_Service WHERE Name='AIObservatory'"
 if($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'NT AUTHORITY\LocalService'){throw 'Service gate'}
 Restart-Service AIObservatory
}
Invoke-LabMsi '/x'
if(Get-Service AIObservatory -ErrorAction SilentlyContinue){throw 'Service still registered'}
Write-Output 'PASS MSI lifecycle with monitoring disabled'

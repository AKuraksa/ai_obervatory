#Requires -RunAsAdministrator
param([switch]$ConfirmRetirement)
$ErrorActionPreference='Stop'
$owner='HKLM:\SOFTWARE\ObservatoryLab22'
$base='HKLM:\SOFTWARE\AIObservatory'
$user='Registry::HKEY_USERS\S-1-5-19\Software\AIObservatory'
$o=Get-ItemProperty $owner
$msi="$PSScriptRoot\AIObservatory-x64.msi"
if(!$ConfirmRetirement -or (Get-FileHash $msi).Hash -ne $o.Package -or $o.Thumb -notmatch '^[A-F0-9]{40}$'){throw 'Check ownership, package and retirement confirmation'}
if(Get-Service AIObservatory -ErrorAction SilentlyContinue){
 if(Test-Path $base){
  New-ItemProperty $base -Name Enabled -PropertyType DWord -Value 0 -Force | Out-Null
  New-ItemProperty $base -Name Retire -PropertyType DWord -Value 1 -Force | Out-Null
  if((Get-Service AIObservatory).Status -eq 'Stopped'){Start-Service AIObservatory}
  foreach($i in 1..45){
   if((Get-ItemProperty $user -ErrorAction SilentlyContinue).Retired){break}
   Start-Sleep 1
  }
  if(!(Get-ItemProperty $user).Retired){throw 'Identity retirement incomplete'}
 }
 $proc=Start-Process msiexec.exe -ArgumentList ('/x "'+$msi+'" /qn /norestart') -Wait -PassThru -WindowStyle Hidden
 if($proc.ExitCode -ne 0){throw 'MSI removal incomplete'}
}
foreach($key in $base,$user){if(Test-Path $key){Remove-Item -LiteralPath $key -Recurse}}
$path="Cert:\LocalMachine\Root\$($o.Thumb)"
if(Test-Path $path){Remove-Item -LiteralPath $path}
Remove-Item -LiteralPath $owner

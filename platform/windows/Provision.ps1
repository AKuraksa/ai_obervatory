#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Audit,[Parameter(Mandatory)][string]$Issuer,
 [Parameter(Mandatory)][string]$AnchorFile,[string]$TicketFile,[switch]$Enable,[ValidateRange(10,86400)][int]$IntervalSeconds=1800)
$ErrorActionPreference='Stop'
if(![Environment]::Is64BitProcess -or $Audit -eq $Issuer){throw 'Use x64 and separate origins'}
foreach($u in $Audit,$Issuer){
 if($u -cnotmatch '^https://[a-z0-9.-]+(:[0-9]+)?$' -or ([uri]$u).Authority -cne $u.Substring(8)){throw 'Invalid origin'}
}
$anchor=(Get-Content -Raw -LiteralPath $AnchorFile).Trim()
if($anchor -cnotmatch '^[A-Za-z0-9+/]{122}==$'){throw 'Invalid authority'}
$base='HKLM:\SOFTWARE\AIObservatory'
$b="$base\Bootstrap"
$user='Registry::HKEY_USERS\S-1-5-19\Software\AIObservatory'
$state=Get-ItemProperty $user -ErrorAction SilentlyContinue
if($state.Retired -or ($state.Grant -and !$state.Handle)){throw 'Invalid or retired identity'}
$fields=@{Audit=$Audit;Issuer=$Issuer;Authority=$anchor}
if(Test-Path $base){
 $old=Get-ItemProperty $base
 foreach($k in $fields.Keys){if($old.$k -and $old.$k -cne $fields[$k]){throw 'Policy mismatch. Review migration.'}}
 if($old.Retire){throw 'Retirement pending'}
}else{New-Item $base | Out-Null}
if(!$state.Grant){
 if(!$TicketFile){throw 'Individual ticket required'}
 $ticket=(Get-Content -Raw -LiteralPath $TicketFile).Trim()
 if($ticket -cnotmatch '^[0-9a-f]{64}$'){throw 'Invalid ticket'}
 if(!(Test-Path $b)){New-Item $b | Out-Null}
$acl=Get-Acl $b
$acl.SetAccessRuleProtection($true,$false)
foreach($sid in 'S-1-5-18','S-1-5-32-544','S-1-5-19'){
 $rights=if($sid -eq 'S-1-5-19'){'ReadKey'}else{'FullControl'}
 $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),$rights,'Allow'))
}
Set-Acl $b $acl
New-ItemProperty $b -Name Voucher -Value $ticket -PropertyType String -Force | Out-Null
}
foreach($k in $fields.Keys){New-ItemProperty $base -Name $k -Value $fields[$k] -PropertyType String -Force | Out-Null}
New-ItemProperty $base -Name IntervalSeconds -Value $IntervalSeconds -PropertyType DWord -Force | Out-Null
New-ItemProperty $base -Name Enabled -Value ([int]$Enable.IsPresent) -PropertyType DWord -Force | Out-Null
if($Enable){
 $service=Get-Service AIObservatory
 if($service.Status -eq 'Stopped'){Start-Service AIObservatory}
 $service.WaitForStatus('Running',[timespan]::FromSeconds(30))
 New-ItemProperty $base -Name Request -Value ([guid]::NewGuid().ToString()) -PropertyType String -Force | Out-Null
}

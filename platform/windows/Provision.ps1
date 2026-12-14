#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Audit,[Parameter(Mandatory)][string]$Issuer,
 [Parameter(Mandatory)][string]$AnchorFile,[Parameter(Mandatory)][string]$TicketFile,[switch]$Enable)
$ErrorActionPreference='Stop'
if(![Environment]::Is64BitProcess -or $Audit -eq $Issuer){throw 'Use x64 and separate origins'}
foreach($u in $Audit,$Issuer){
 if($u -cnotmatch '^https://[a-z0-9.-]+(:[0-9]+)?$' -or ([uri]$u).Authority -cne $u.Substring(8)){throw 'Invalid origin'}
}
$anchor=(Get-Content -Raw -LiteralPath $AnchorFile).Trim()
$ticket=(Get-Content -Raw -LiteralPath $TicketFile).Trim()
if($anchor -cnotmatch '^[A-Za-z0-9+/]{122}==$' -or $ticket -cnotmatch '^[0-9a-f]{64}$'){throw 'Invalid deployment inputs'}
$base='HKLM:\SOFTWARE\AIObservatory'
if(Test-Path -LiteralPath $base){throw 'Refusing existing policy. Use managed rotation.'}
New-Item $base | Out-Null
$b="$base\Bootstrap"
New-Item $b | Out-Null
$acl=Get-Acl $b
$acl.SetAccessRuleProtection($true,$false)
foreach($sid in 'S-1-5-18','S-1-5-32-544','S-1-5-19'){
 $rights=if($sid -eq 'S-1-5-19'){'ReadKey'}else{'FullControl'}
 $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),$rights,'Allow'))
}
Set-Acl $b $acl
New-ItemProperty $b -Name Voucher -Value $ticket -PropertyType String | Out-Null
New-ItemProperty $base -Name Audit -Value $Audit -PropertyType String | Out-Null
New-ItemProperty $base -Name Issuer -Value $Issuer -PropertyType String | Out-Null
New-ItemProperty $base -Name Authority -Value $anchor -PropertyType String | Out-Null
New-ItemProperty $base -Name Enabled -Value ([int]$Enable.IsPresent) -PropertyType DWord | Out-Null
if(Get-Service AIObservatory -ErrorAction SilentlyContinue){Restart-Service AIObservatory}

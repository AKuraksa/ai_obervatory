# Run from a reviewed, administrator-protected delivery folder on a disposable guest.
#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Audit,[Parameter(Mandatory)][string]$Issuer,
 [Parameter(Mandatory)][string]$Authority,[Parameter(Mandatory)][string]$ExpectedManifestHash)
$ErrorActionPreference='Stop'
if(![Environment]::Is64BitProcess -or $Authority -cnotmatch '^[A-Za-z0-9+/]{122}==$' -or $Audit -eq $Issuer){throw 'Invalid configuration'}
foreach($u in $Audit,$Issuer){
 if($u -cnotmatch '^https://[a-z0-9.-]+(:[0-9]+)?$' -or ([uri]$u).Authority -cne $u.Substring(8)){throw 'Invalid HTTPS origin'}
}
$base="$env:ProgramFiles\AI Observatory"
$policy='HKLM:\SOFTWARE\AIObservatory'
if((Test-Path -LiteralPath $base) -or (Test-Path -LiteralPath $policy)){throw 'Existing deployment'}
$manifest=Join-Path $PSScriptRoot 'files.json'
if((Get-FileHash -LiteralPath $manifest).Hash -ne $ExpectedManifestHash){throw 'Distribution digest mismatch'}
$hashes=Get-Content -Raw -LiteralPath $manifest | ConvertFrom-Json
$files='Endpoint.exe','Endpoint.dll','Endpoint.deps.json','Endpoint.runtimeconfig.json'
foreach($n in $files){if((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $n)).Hash -ne $hashes.$n){throw 'Untrusted file'}}
New-Item -ItemType Directory -Path $base | Out-Null
foreach($n in $files){
 Copy-Item -LiteralPath (Join-Path $PSScriptRoot $n) -Destination $base
 if((Get-FileHash -LiteralPath (Join-Path $base $n)).Hash -ne $hashes.$n){throw 'Copy failure'}
}
New-Item -Path $policy | Out-Null
foreach($key in 'Audit','Issuer','Authority'){
 New-ItemProperty -LiteralPath $policy -Name $key -Value (Get-Variable -Name $key -ValueOnly) -PropertyType String | Out-Null
}
New-ItemProperty -LiteralPath $policy -Name Enabled -PropertyType DWord -Value 1 | Out-Null
Write-Output 'Installed. Run under the authorized standard account via IT scheduling.'

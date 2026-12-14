#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
$base="$env:ProgramFiles\AI Observatory"
$policy='HKLM:\SOFTWARE\AIObservatory'
if(!(Test-Path -LiteralPath $policy) -or !(Test-Path -LiteralPath $base)){throw 'Deployment missing'}
if((Get-Item -LiteralPath $base).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Refuse linked directory'}
Set-ItemProperty -LiteralPath $policy -Name Enabled -Value 0
foreach($file in 'Endpoint.exe','Endpoint.dll','Endpoint.deps.json','Endpoint.runtimeconfig.json'){
 $target=Join-Path $base $file
 if((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Refuse linked file'}
 Remove-Item -LiteralPath $target
}
if(!(Get-ChildItem -LiteralPath $base -Force)){Remove-Item -LiteralPath $base}
foreach($key in 'Audit','Issuer','Authority','Enabled'){Remove-ItemProperty -LiteralPath $policy -Name $key}
if(!(Get-Item -LiteralPath $policy).ValueCount -and !(Get-Item -LiteralPath $policy).SubKeyCount){Remove-Item -LiteralPath $policy}

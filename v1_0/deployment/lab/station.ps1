# Run only in a clean disposable lab VM, elevated 64-bit PowerShell.
param([switch]$DisposableVM,[string]$LabIP,[string]$ChromeMSI,[string]$EdgeMSI)
$ErrorActionPreference='Stop'
if (!$DisposableVM -or ![Environment]::Is64BitProcess -or !(Get-CimInstance Win32_OperatingSystem).Caption.Contains('Windows 11')) {throw 'Expected disposable Windows 11 x64'}
$cfg=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'deployment.json') | ConvertFrom-Json
$id=$cfg.id
if ($id -cnotmatch '^[a-p]{32}$' -or $cfg.policy.Scope -cne 'fleet' -or $cfg.policy.Enabled -ne $true -or $cfg.policy.Authority -cnotmatch '^[A-Za-z0-9+/]{122}==$') {throw 'Unexpected deployment data'}
$root='C:\ObservatoryLab'
if(Test-Path -LiteralPath $root){throw 'Use a fresh VM or remove previous lab first'}
. "$PSScriptRoot\endpoint.ps1"
$kind=Get-LabEndpointKind $cfg.host
if($kind -eq 'ip' -and $LabIP){throw 'Omit -LabIP for IP-only deployment. No hosts entry is required.'}
$hostsFile=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
if($LabIP){
 if((Get-LabEndpointKind $LabIP) -ne 'ip'){throw 'Use a private lab IPv4 address'}
 if(Select-String -LiteralPath $hostsFile -SimpleMatch $cfg.host){throw 'Existing hosts record; inspect manually'}
}
foreach($entry in @(@{File=$ChromeMSI;Signer='Google LLC'},@{File=$EdgeMSI;Signer='Microsoft Corporation'})){
 if(!$entry.File){continue}
 $msi=(Resolve-Path -LiteralPath $entry.File).ProviderPath
 $sig=Get-AuthenticodeSignature -LiteralPath $msi
 if($msi -notlike '*.msi' -or $sig.Status -ne 'Valid' -or !$sig.SignerCertificate.Subject.Contains("CN=$($entry.Signer),")){throw 'Unexpected MSI signer'}
 $result=Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -WindowStyle Hidden -ArgumentList "/i `"$msi`" /qn /norestart" -Wait -PassThru
 if($result.ExitCode -ne 0){throw "Installer exit $($result.ExitCode); verify the VM before retrying"}
}
$paths=@("HKLM:\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\$id","HKLM:\SOFTWARE\Policies\Microsoft\Edge\3rdparty\extensions\$id")
foreach($p in $paths){if(Test-Path -LiteralPath $p){throw 'Extension policy already exists'}}
New-Item -ItemType Directory -Path $root | Out-Null
& icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
if($LASTEXITCODE -ne 0){throw 'Failed to protect lab files'}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'deployment.json') -Destination $root
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'sensor') -Destination $root -Recurse
if($LabIP){
 $line="`r`n$LabIP $($cfg.host) # OBS-$id`r`n"
 [IO.File]::WriteAllText("$root\hosts-entry.txt",$line,[Text.Encoding]::ASCII)
 [IO.File]::AppendAllText($hostsFile,$line,[Text.Encoding]::ASCII)
}
foreach($name in 'station.cjs','profile.cjs','enroll.cjs','endpoint.cjs','endpoint.ps1','diagnose.ps1','remove.ps1'){
 Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $root
}
foreach($p in $paths){
 $policy="$p\policy"
 New-Item -Path $policy -Force | Out-Null
 New-ItemProperty -LiteralPath $policy -Name Authority -PropertyType String -Value $cfg.policy.Authority | Out-Null
 New-ItemProperty -LiteralPath $policy -Name Scope -PropertyType String -Value fleet | Out-Null
 New-ItemProperty -LiteralPath $policy -Name Enabled -PropertyType DWord -Value 1 | Out-Null
}
Write-Output "Lab extension ID $id. Load C:\ObservatoryLab\sensor in the dedicated profiles. Check chrome://policy and edge://policy."

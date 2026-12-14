#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Server,[Parameter(Mandatory)][string]$Release,
 [Parameter(Mandatory)][string]$Bootstrap,[Parameter(Mandatory)][string]$SignerHash)
$ErrorActionPreference='Stop'
if(![Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Build -lt 22000){throw 'Windows 11 x64 required'}
if($Server -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' -or ([ipaddress]$Server).ToString() -ne $Server){throw 'Private IPv4 required'}
$Release=(Resolve-Path -LiteralPath $Release).Path
$Bootstrap=(Resolve-Path -LiteralPath $Bootstrap).Path
if((Get-FileHash "$Release\lab-signing.pem").Hash -ne $SignerHash){throw 'Unknown signer'}
$cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new("$Release\lab-signing.pem")
$rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
$sums=[IO.File]::ReadAllBytes("$Release\SHA256SUMS")
if($cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date) -or !$rsa.VerifyData($sums,[IO.File]::ReadAllBytes("$Release\signature.bin"),[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)){throw 'Invalid release signature'}
$lines=[Text.Encoding]::ASCII.GetString($sums).Split([char]10)
foreach($file in 'release.json','AIObservatory-x64.msi','Provision.ps1','Diagnose.ps1','remove-client.ps1','lab-client.ps1'){
 if($lines -notcontains ((Get-FileHash -LiteralPath "$Release\$file").Hash+"  $file")){throw 'Artifact mismatch'}
}
if((Get-Content "$Release\release.json" -Raw | ConvertFrom-Json).version -ne '0.2.4'){throw 'Wrong release'}
$owner='HKLM:\SOFTWARE\ObservatoryLab22'
$base='HKLM:\SOFTWARE\AIObservatory'
$state='Registry::HKEY_USERS\S-1-5-19\Software\AIObservatory'
$ca=[Security.Cryptography.X509Certificates.X509Certificate2]::new("$Bootstrap\root.pem")
$path="Cert:\LocalMachine\Root\$($ca.Thumbprint)"
if(!(Test-Path $owner)){
 if((Test-Path $path) -or (Test-Path $base) -or (Test-Path $state) -or (Get-Service AIObservatory -ErrorAction SilentlyContinue)){throw 'Existing installation or trust. Use clean guest.'}
 New-Item $owner | Out-Null
 New-ItemProperty $owner -Name Thumb -Value $ca.Thumbprint | Out-Null
 New-ItemProperty $owner -Name Package -Value (Get-FileHash "$Release\AIObservatory-x64.msi").Hash | Out-Null
}
$o=Get-ItemProperty $owner
if($o.Thumb -ne $ca.Thumbprint -or $o.Package -ne (Get-FileHash "$Release\AIObservatory-x64.msi").Hash){throw 'Different deployment'}
if(!(Test-Path $path)){
 $store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
 $store.Open('ReadWrite')
 try{$store.Add($ca)}finally{$store.Close()}
}
if(!(Get-Service AIObservatory -ErrorAction SilentlyContinue)){
 $proc=Start-Process msiexec.exe -ArgumentList ('/i "'+$Release+'\AIObservatory-x64.msi" /qn /norestart') -Wait -PassThru -WindowStyle Hidden
 if($proc.ExitCode -ne 0){throw "MSI status $($proc.ExitCode)"}
}
$svc=Get-CimInstance Win32_Service -Filter "Name='AIObservatory'"
if($svc.StartName -ne 'NT AUTHORITY\LocalService'){throw 'Unexpected service identity'}
& "$Release\Provision.ps1" -Audit "https://$($Server):9443" -Issuer "https://$($Server):9444" -AnchorFile "$Bootstrap\anchor" -TicketFile "$Bootstrap\client.ticket" -IntervalSeconds 10 -Enable
$request=(Get-ItemProperty $base).Request
foreach($i in 1..90){
 $record=Get-ItemProperty $state -ErrorAction SilentlyContinue
 if($record.Handle -cmatch '^[0-9a-f]{64}$' -and $record.Grant -and $record.Done -eq $request){break}
 Start-Sleep 1
}
& "$Release\Diagnose.ps1"
if(!$record.Grant -or $record.Done -ne $request){throw 'Local enrollment or cycle pending. Check diagnostics and resume.'}
Remove-ItemProperty -LiteralPath "$base\Bootstrap" -Name Voucher -ErrorAction SilentlyContinue
Write-Output 'Local grant and cycle recorded. Verify independent acceptance on Debian with verify-client.sh.'

#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidateSet('install','authorize','disable','repair','upgrade','check')][string]$Action,
 [string]$Release,[string]$SignerHash,[string]$Bootstrap,[string]$Server)
$ErrorActionPreference='Stop'
$root='HKLM:\SOFTWARE\AIObservatory'
if($Action -eq 'disable'){
 Set-ItemProperty $root Enabled 0
 return
}
if(!$Release -or !$SignerHash){throw 'Trusted release and independent pin required'}
$Release=(Resolve-Path -LiteralPath $Release).Path
if((Get-FileHash -LiteralPath "$Release\lab-signing.pem").Hash -ne $SignerHash){throw 'Unknown signer'}
$cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new("$Release\lab-signing.pem")
$rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
$sums=[IO.File]::ReadAllBytes("$Release\SHA256SUMS")
if($cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date) -or !$rsa.VerifyData($sums,[IO.File]::ReadAllBytes("$Release\signature.bin"),[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)){throw 'Invalid signature'}
$lines=[Text.Encoding]::ASCII.GetString($sums).Split([char]10)
foreach($file in 'release.json','AIObservatory-x64.msi','Provision.ps1','Diagnose.ps1','Fleet.ps1'){
 if($lines -notcontains ((Get-FileHash -LiteralPath "$Release\$file").Hash+"  $file")){throw 'Artifact mismatch'}
}
if((Get-Content "$Release\release.json" -Raw | ConvertFrom-Json).version -ne '0.2.4'){throw 'Wrong release'}
if($Action -eq 'check'){& "$Release\Diagnose.ps1";return}
if($Action -eq 'authorize'){
 if(!$Bootstrap -or !$Server){throw 'Individual protected device bootstrap required'}
 & "$Release\Provision.ps1" -Audit "https://$($Server):9443" -Issuer "https://$($Server):9444" -AnchorFile "$Bootstrap\anchor" -TicketFile "$Bootstrap\ticket" -IntervalSeconds 1800 -Enable
 $user='Registry::HKEY_USERS\S-1-5-19\Software\AIObservatory'
 foreach($n in 1..90){
  $r=Get-ItemProperty $user -ErrorAction SilentlyContinue
  if($r.Grant -and $r.Done -eq (Get-ItemProperty $root).Request){
   Remove-ItemProperty "$root\Bootstrap" Voucher -ErrorAction SilentlyContinue
   return
  }
  Start-Sleep 1
 }
 throw 'Enrollment pending. Retry with same identity.'
}
if($Action -eq 'install' -and (Get-Service AIObservatory -ErrorAction SilentlyContinue)){throw 'Already installed'}
$mode=if($Action -eq 'repair'){'/fa'}else{'/i'}
$p=Start-Process msiexec.exe -ArgumentList ($mode+' "'+$Release+'\AIObservatory-x64.msi" /qn /norestart') -Wait -WindowStyle Hidden -PassThru
if($p.ExitCode){throw "MSI result $($p.ExitCode)"}

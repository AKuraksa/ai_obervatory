#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidateSet('cursor','windsurf','ollama','lmstudio','gpt4all','chatgpt-desktop','claude-desktop')][string]$App,
 [Parameter(Mandatory)][string[]]$ApprovedExecutable)
$ErrorActionPreference='Stop'
if($ApprovedExecutable.Count -gt 3 -or !$ApprovedExecutable.Count){throw 'Supply one to three independently approved files'}
$values=foreach($path in $ApprovedExecutable){
 $s=Get-AuthenticodeSignature -LiteralPath $path
 if($s.Status -ne 'Valid'){throw 'Untrusted approved installer input'}
 $hash=[Security.Cryptography.SHA256]::Create().ComputeHash($s.SignerCertificate.RawData)
 [BitConverter]::ToString($hash).Replace('-','')
}
$key='HKLM:\SOFTWARE\AIObservatory\Publishers'
if(!(Test-Path $key)){New-Item $key | Out-Null}
New-ItemProperty $key -Name $App -PropertyType String -Value ($values -join ',') -Force | Out-Null

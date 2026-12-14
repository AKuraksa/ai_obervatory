# Current standard account only. The trusted IT channel supplies one private ticket file per installation.
param([Parameter(Mandatory)][ValidateSet('Endpoint','Chrome','Edge')][string]$Module,
 [Parameter(Mandatory)][string]$Ticket,[string]$ExtensionId,[string]$Authority)
$ErrorActionPreference='Stop'
$token=(Get-Content -LiteralPath $Ticket -Raw).Trim()
if($token -cnotmatch '^[0-9a-f]{64}$'){throw 'Invalid ticket'}
if($Module -eq 'Endpoint'){
 $path='HKCU:\Software\AIObservatory'
}else{
 if($ExtensionId -cnotmatch '^[a-p]{32}$' -or $Authority -cnotmatch '^[A-Za-z0-9+/]{122}==$'){throw 'Invalid policy'}
 $vendor=if($Module -eq 'Chrome'){'Google\Chrome'}else{'Microsoft\Edge'}
 $path="HKCU:\Software\Policies\$vendor\3rdparty\extensions\$ExtensionId\policy"
}
if(Test-Path -LiteralPath $path){throw 'Existing enrollment or managed policy. Review before changing.'}
New-Item -Path $path -Force | Out-Null
New-ItemProperty -LiteralPath $path -Name Voucher -PropertyType String -Value $token | Out-Null
if($Module -ne 'Endpoint'){
 New-ItemProperty -LiteralPath $path -Name Authority -PropertyType String -Value $Authority | Out-Null
 New-ItemProperty -LiteralPath $path -Name Scope -PropertyType String -Value fleet | Out-Null
 New-ItemProperty -LiteralPath $path -Name Enabled -PropertyType DWord -Value 1 | Out-Null
}

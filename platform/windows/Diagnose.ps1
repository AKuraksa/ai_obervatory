param([string]$ExtensionId)
$ErrorActionPreference='Stop'
$root='HKLM:\SOFTWARE\AIObservatory'
$p=Get-ItemProperty $root -ErrorAction SilentlyContinue
$s=Get-Service AIObservatory -ErrorAction SilentlyContinue
$bin="$env:ProgramFiles\AI Observatory\Endpoint.exe"
$result=[ordered]@{Version='0.2.1';Service=[string]$s.Status;PolicyEnabled=($p.Enabled -eq 1);Enrollment='unknown';Executable=(Test-Path -LiteralPath $bin);Signature='missing'}
if($result.Executable){$result.Signature=[string](Get-AuthenticodeSignature -LiteralPath $bin).Status}
if(Get-ItemPropertyValue -LiteralPath 'Registry::HKEY_USERS\S-1-5-19\Software\AIObservatory' -Name Handle -ErrorAction SilentlyContinue){$result.Enrollment='local grant recorded; server status unknown'}
foreach($k in 'Issuer','Audit'){
 $url=$p.$k
 $result[$k]='unconfigured'
 if($url -cmatch '^https://[a-z0-9.-]+(:[0-9]+)?$'){
  try{
   $request=[Net.HttpWebRequest]::Create("$url/health")
   $request.AllowAutoRedirect=$false
   $request.CheckCertificateRevocationList=$true
   $request.Timeout=5000
   $reply=$request.GetResponse()
   $result[$k]=[int]$reply.StatusCode
   $reply.Dispose()
  }catch{$result[$k]='connection or TLS failure'}
 }
}
if($ExtensionId -cmatch '^[a-p]{32}$'){
 foreach($v in 'Google\Chrome','Microsoft\Edge','BraveSoftware\Brave'){
  $result[$v]=Test-Path -LiteralPath "HKLM:\Software\Policies\$v\3rdparty\extensions\$ExtensionId\policy"
 }
}
$result | ConvertTo-Json

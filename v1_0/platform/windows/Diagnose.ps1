param([string]$ExtensionId)
$ErrorActionPreference='Stop'
$root='HKLM:\SOFTWARE\AIObservatory'
$p=Get-ItemProperty $root -ErrorAction SilentlyContinue
$s=Get-Service AIObservatory -ErrorAction SilentlyContinue
$bin="$env:ProgramFiles\AI Observatory\Endpoint.exe"
$result=[ordered]@{Version='0.2.5';Service=[string]$s.Status;PolicyEnabled=($p.Enabled -eq 1);Enrollment='unknown';Executable=(Test-Path -LiteralPath $bin);Signature='missing'}
if($result.Executable){$result.Signature=[string](Get-AuthenticodeSignature -LiteralPath $bin).Status}
if(Get-ItemPropertyValue -LiteralPath 'Registry::HKEY_USERS\S-1-5-19\Software\AIObservatory' -Name Handle -ErrorAction SilentlyContinue){$result.Enrollment='local grant recorded; server status unknown'}
$result.Policy=if(!$p){'missing'}elseif(!$p.Authority -or !$p.Issuer -or !$p.Audit){'invalid'}elseif($p.Enabled -eq 0){'disabled'}elseif($p.Enabled -eq 1){'enabled'}else{'invalid'}
if($result.Policy -eq 'enabled' -and $result.Enrollment -eq 'unknown'){$result.Enrollment='no local handle visible'}
foreach($k in 'Issuer','Audit'){
 $url=$p.$k
 $result[$k]='unconfigured'
 if($url -cmatch '^https://[a-z0-9.-]+(:[0-9]+)?$'){
  $tcp=$null
  $ssl=$null
  try{
   $uri=[uri]$url
   $result[$k]='DNS failure'
   [void][Net.Dns]::GetHostAddresses($uri.Host)
   $result[$k]='TCP failure'
   $tcp=[Net.Sockets.TcpClient]::new()
   if(!$tcp.ConnectAsync($uri.Host,$uri.Port).Wait(5000)){continue}
   $tcp.ReceiveTimeout=5000
   $tcp.SendTimeout=5000
   $ssl=[Net.Security.SslStream]::new($tcp.GetStream(),$false)
   $result[$k]='TLS trust, name or handshake failure'
   try{$ssl.AuthenticateAsClient($uri.Host,[Security.Cryptography.X509Certificates.X509CertificateCollection]::new(),[Security.Authentication.SslProtocols]::None,$true)}
   catch{
    if($ssl.RemoteCertificate){
     $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
     $chain.ChainPolicy.RevocationMode='Online'
     $chain.ChainPolicy.RevocationFlag='ExcludeRoot'
     [void]$chain.Build([Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate))
     if($chain.ChainStatus.Status -match 'Revoked|Revocation'){$result[$k]='certificate revoked or revocation unavailable'}
     $chain.Dispose()
    }
    continue
   }
   $result[$k]='HTTP failure'
   $path=if($k -eq 'Audit'){'ready'}else{'health'}
   $bytes=[Text.Encoding]::ASCII.GetBytes("GET /$path HTTP/1.1`r`nHost: $($uri.Authority)`r`nConnection: close`r`n`r`n")
   $ssl.Write($bytes,0,$bytes.Length)
   $buffer=New-Object byte[] 96
   $n=$ssl.Read($buffer,0,96)
   if([Text.Encoding]::ASCII.GetString($buffer,0,$n) -match '^HTTP/1\.[01] ([0-9]{3}) '){$result[$k]=[int]$Matches[1]}
  }catch{}finally{if($ssl){$ssl.Dispose()};if($tcp){$tcp.Dispose()}}
 }
}
if($ExtensionId -cmatch '^[a-p]{32}$'){
 foreach($v in 'Google\Chrome','Microsoft\Edge','BraveSoftware\Brave'){
  $result[$v]=[ordered]@{Applied='Verify in browser policy page and popup';Configured=Test-Path -LiteralPath "HKLM:\Software\Policies\$v\3rdparty\extensions\$ExtensionId\policy"}
 }
}
$result | ConvertTo-Json

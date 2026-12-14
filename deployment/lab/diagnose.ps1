$ErrorActionPreference='Stop'
$cfg=Get-Content -Raw -LiteralPath "$PSScriptRoot\deployment.json" | ConvertFrom-Json
$name=$cfg.host
. "$PSScriptRoot\endpoint.ps1"
$kind=Get-LabEndpointKind $name
[DateTime]::UtcNow
if($kind -eq 'dns'){
 Resolve-DnsName -Name $name -Type A | Select-Object Name,IPAddress
 Test-NetConnection -ComputerName $name -Port 443 | Select-Object RemoteAddress,TcpTestSucceeded
}else{Write-Output "Direct IPv4, no DNS lookup. Expected IP SAN $name"}
$uri=[uri]"https://$name/health"
$proxy=[System.Net.WebRequest]::DefaultWebProxy
Write-Output ("System proxy bypass for lab: "+$proxy.IsBypassed($uri))
foreach($key in 'Google\Chrome','Microsoft\Edge'){
 $reg="HKLM:\SOFTWARE\Policies\$key"
 Write-Output ("$key proxy mode: "+(Get-ItemProperty -LiteralPath $reg -ErrorAction SilentlyContinue).ProxyMode)
 $policy=Get-ItemProperty -LiteralPath "$reg\3rdparty\extensions\$($cfg.id)\policy" -ErrorAction SilentlyContinue
 Write-Output ("Fleet policy match: "+($policy.Enabled -eq 1 -and $policy.Scope -eq 'fleet' -and $policy.Authority -eq $cfg.policy.Authority))
}
$tls=$null
$tcp=[Net.Sockets.TcpClient]::new()
try {
 if($kind -eq 'ip'){$tcp.Connect([ipaddress]$name,443)}else{$tcp.Connect($name,443)}
 Write-Output "TCP 443 connected"
 $verify=[Net.Security.RemoteCertificateValidationCallback]{
   param($sender,$cert,$chain,$errors)
   [Console]::WriteLine("TLS validation: $errors")
   foreach($element in $chain.ChainElements){
     $hash=[Security.Cryptography.SHA256]::Create().ComputeHash($element.Certificate.RawData)
     [Console]::WriteLine(([BitConverter]::ToString($hash)).Replace('-',':')+" expires "+$element.Certificate.NotAfter.ToUniversalTime().ToString('s'))
   }
   return $errors -eq [Net.Security.SslPolicyErrors]::None
 }
 $tls=[Net.Security.SslStream]::new($tcp.GetStream(),$false,$verify)
 $tls.AuthenticateAsClient($name)
 Write-Output $tls.SslProtocol
} finally {if($tls){$tls.Dispose()};$tcp.Dispose()}

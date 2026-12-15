function Get-LabEndpointKind([string]$Address) {
 if ($Address -cmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' -and
     $Address -cmatch '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\z' -and
     ([ipaddress]$Address).ToString() -ceq $Address) {return 'ip'}
 if ($Address.Length -le 253 -and $Address -cmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\z') {return 'dns'}
 throw 'Expected a canonical RFC 1918 IPv4 address or lowercase FQDN'
}

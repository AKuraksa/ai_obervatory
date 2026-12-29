# Authenticode signature of a release file with a PFX certificate.
#
#   AO_SIGN_PFX             path to the .pfx with the code signing certificate and its key
#   AO_SIGN_PASSWORD        password of the .pfx (environment only, never a parameter)
#   AO_SIGN_TIMESTAMP_URL   optional RFC 3161 time stamp server; without it the
#                           signature is valid only while the certificate is
#
# Uses signtool.exe (Windows SDK) or osslsigncode when one is on PATH or named
# by AO_SIGNTOOL, otherwise the built-in Set-AuthenticodeSignature. Afterwards
# it checks that the file carries a signature of exactly this certificate.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'

$pfx = $env:AO_SIGN_PFX
if (!$pfx -or !(Test-Path -LiteralPath $pfx -PathType Leaf)) { throw "AO_SIGN_PFX neukazuje na soubor .pfx." }
$password = if ($env:AO_SIGN_PASSWORD) { $env:AO_SIGN_PASSWORD } else { '' }
$stamp = $env:AO_SIGN_TIMESTAMP_URL
if ($stamp -and $stamp -notmatch '^https?://[^\s"]+$') { throw 'AO_SIGN_TIMESTAMP_URL musí být adresa http(s)://.' }

# The key exists only for the lifetime of this object (no PersistKeySet).
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path -LiteralPath $pfx).ProviderPath, $password)
try {
    if (!$cert.HasPrivateKey) { throw "$pfx neobsahuje soukromý klíč." }
    $codeSigning = $cert.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
        ForEach-Object { $_.EnhancedKeyUsages } | Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.3' }
    if (!$codeSigning) { throw "Certifikát $($cert.Subject) není určen k podepisování kódu (EKU 1.3.6.1.5.5.7.3.3)." }

    $tool = if ($env:AO_SIGNTOOL) { Get-Command $env:AO_SIGNTOOL -ErrorAction Stop } else {
        Get-Command signtool.exe, osslsigncode.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    if ($tool -and $tool.Name -like 'signtool*') {
        # signtool takes the password only as an argument; a build machine should be single-user.
        $a = @('sign', '/fd', 'SHA256', '/f', $pfx, '/p', $password)
        if ($stamp) { $a += @('/tr', $stamp, '/td', 'SHA256') }
        & $tool.Source @a $Path
        if ($LASTEXITCODE -ne 0) { throw "signtool skončil s kódem $LASTEXITCODE." }
    } elseif ($tool) {
        $out = "$Path.signed"
        $a = @('sign', '-pkcs12', $pfx, '-pass', $password, '-h', 'sha256', '-in', $Path, '-out', $out)
        if ($stamp) { $a += @('-ts', $stamp) }
        & $tool.Source @a
        if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue; throw "osslsigncode skončil s kódem $LASTEXITCODE." }
        Move-Item -LiteralPath $out -Destination $Path -Force
    } else {
        $p = @{ LiteralPath = $Path; Certificate = $cert; HashAlgorithm = 'SHA256'; IncludeChain = 'NotRoot' }
        if ($stamp) { $p.TimestampServer = $stamp }
        $r = Set-AuthenticodeSignature @p
        if (!$r.SignerCertificate) { throw "Podpis selhal: $($r.StatusMessage)" }
    }

    # A self-signed or not yet trusted certificate gives UnknownError here; that
    # is a matter of trust on the stations, not of the signature itself.
    $check = Get-AuthenticodeSignature -LiteralPath $Path
    if (!$check.SignerCertificate -or $check.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
        throw "Soubor po podpisu nenese podpis certifikátu $($cert.Thumbprint) ($($check.Status))."
    }
    if ($check.Status -notin 'Valid', 'UnknownError') { throw "Podpis $Path je neplatný: $($check.Status) $($check.StatusMessage)" }
    Write-Host "Podepsáno: $Path ($($cert.Subject), otisk $($cert.Thumbprint), stav na tomto počítači: $($check.Status))"
} finally {
    $cert.Dispose()
}

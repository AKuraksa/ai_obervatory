# Tests of signing (Sign-AOFile.ps1) and of Install-AOAgent.ps1 -RequireSignature
# on synthetic files only: -UnsignedPe is any unsigned PE (build.ps1 Test passes
# ao-buildtools.exe), the certificates are self-signed, made in memory and
# deleted afterwards. Nothing is installed and no certificate store is changed.
# A valid signature from a trusted certificate would need a change of the
# trusted root store, so that case is not covered here.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$UnsignedPe)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$install = Join-Path $here '..\gpo\Install-AOAgent.ps1'
$sign = Join-Path $here 'Sign-AOFile.ps1'
$work = Join-Path ([IO.Path]::GetTempPath()) ("ao-trust-" + [guid]::NewGuid().ToString('N'))
$failures = 0

function New-TestCertificate([string]$Name, [string]$Pfx, [string]$Password, [bool]$CodeSigning = $true) {
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $rsa,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $usage = [Security.Cryptography.OidCollection]::new()
    $oid = if ($CodeSigning) { '1.3.6.1.5.5.7.3.3' } else { '1.3.6.1.5.5.7.3.1' }
    [void]$usage.Add([Security.Cryptography.Oid]::new($oid))
    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($usage, $false))
    $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(7))
    try {
        [IO.File]::WriteAllBytes($Pfx, $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Password))
        return $cert.Thumbprint
    } finally { $cert.Dispose(); $rsa.Dispose() }
}

# Runs Install-AOAgent.ps1 on a share holding $Exe as ao-agent.exe; returns the error text.
function Invoke-Install([string]$Exe, [hashtable]$Arguments) {
    $share = Join-Path $work ("share-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $share | Out-Null
    Copy-Item -LiteralPath $Exe -Destination (Join-Path $share 'ao-agent.exe')
    try { & $install -Share $share -NoTask @Arguments 6>$null | Out-Null; return '' } catch { return $_.Exception.Message }
}

function Test-Case([string]$Name, [scriptblock]$Check) {
    try {
        $ok = & $Check
    } catch {
        $ok = $false
        Write-Host "  výjimka: $($_.Exception.Message)"
    }
    if ($ok) { Write-Host "ok    $Name" } else { Write-Host "CHYBA $Name"; $script:failures++ }
}

$oldPfx, $oldPassword, $oldTool = $env:AO_SIGN_PFX, $env:AO_SIGN_PASSWORD, $env:AO_SIGNTOOL
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $exe = Join-Path $work 'unsigned.exe'
    Copy-Item -LiteralPath $UnsignedPe -Destination $exe
    if ((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'NotSigned') { throw "$UnsignedPe není nepodepsaný soubor PE." }
    $password = [guid]::NewGuid().ToString('N')
    $pfxA = Join-Path $work 'a.pfx'; $pfxB = Join-Path $work 'b.pfx'; $pfxWeb = Join-Path $work 'web.pfx'
    $thumbA = New-TestCertificate 'AO Test Signer A' $pfxA $password
    $thumbB = New-TestCertificate 'AO Test Signer B' $pfxB $password
    [void](New-TestCertificate 'AO Test Web' $pfxWeb $password $false)

    Test-Case 'nepodepsaný soubor s -RequireSignature je odmítnut' {
        $e = Invoke-Install $exe @{ RequireSignature = $true }
        $e -like '*Instalace odmítnuta*nemá platný podpis (NotSigned)*'
    }
    Test-Case 'bez -RequireSignature se stejný soubor spustí (kontrola je jediný rozdíl)' {
        # The synthetic exe is not an agent, so `install` fails after it was started.
        $e = Invoke-Install $exe @{}
        $e -like '*Instalace agenta selhala*' -and $e -notlike '*odmítnuta*'
    }
    Test-Case 'chybný otisk v -SignerThumbprint je odmítnut už při spuštění' {
        $e = Invoke-Install $exe @{ SignerThumbprint = 'abc' }
        $e -like '*nemá 40 hex znaků*'
    }

    $env:AO_SIGNTOOL = $null
    $env:AO_SIGN_PFX = $pfxA
    $env:AO_SIGN_PASSWORD = $password
    $signedA = Join-Path $work 'signed-a.exe'
    Copy-Item -LiteralPath $exe -Destination $signedA
    Test-Case 'Sign-AOFile podepíše soubor certifikátem z AO_SIGN_PFX' {
        & $sign -Path $signedA 6>$null
        (Get-AuthenticodeSignature -LiteralPath $signedA).SignerCertificate.Thumbprint -eq $thumbA
    }
    Test-Case 'Sign-AOFile odmítne certifikát bez určení k podpisu kódu' {
        $env:AO_SIGN_PFX = $pfxWeb
        $copy = Join-Path $work 'web.exe'; Copy-Item -LiteralPath $exe -Destination $copy
        try { & $sign -Path $copy 6>$null; $false } catch { $_.Exception.Message -like '*podepisování kódu*' }
        finally { $env:AO_SIGN_PFX = $pfxA }
    }
    Test-Case 'Sign-AOFile odmítne chybné heslo' {
        $env:AO_SIGN_PASSWORD = 'spatne-heslo'
        $copy = Join-Path $work 'pwd.exe'; Copy-Item -LiteralPath $exe -Destination $copy
        try { & $sign -Path $copy 6>$null; $false } catch { (Get-AuthenticodeSignature -LiteralPath $copy).Status -eq 'NotSigned' }
        finally { $env:AO_SIGN_PASSWORD = $password }
    }
    Test-Case 'podpis nedůvěryhodným certifikátem je odmítnut' {
        $e = Invoke-Install $signedA @{ RequireSignature = $true }
        $e -like '*Instalace odmítnuta*nemá platný podpis (UnknownError)*'
    }
    Test-Case 'soubor podepsaný jiným certifikátem je odmítnut' {
        $e = Invoke-Install $signedA @{ SignerThumbprint = "$($thumbB.ToLowerInvariant())" }
        $e -like "*Instalace odmítnuta*jiným certifikátem*$thumbA*očekáváno $thumbB*"
    }
    Test-Case 'správný otisk nestačí, když Windows certifikátu nedůvěřuje' {
        $e = Invoke-Install $signedA @{ SignerThumbprint = "$thumbB,$thumbA" }
        $e -like '*Instalace odmítnuta*nemá platný podpis*'
    }
    Test-Case 'pozměněný podepsaný soubor je odmítnut' {
        $bytes = [IO.File]::ReadAllBytes($signedA)
        $bytes[[int]($bytes.Length / 3)] = $bytes[[int]($bytes.Length / 3)] -bxor 0xff
        $tampered = Join-Path $work 'tampered.exe'
        [IO.File]::WriteAllBytes($tampered, $bytes)
        $e = Invoke-Install $tampered @{ SignerThumbprint = $thumbA }
        $e -like '*Instalace odmítnuta*nemá platný podpis (HashMismatch)*'
    }
} finally {
    $env:AO_SIGN_PFX, $env:AO_SIGN_PASSWORD, $env:AO_SIGNTOOL = $oldPfx, $oldPassword, $oldTool
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failures) { throw "Testy podpisu: $failures selhalo." }
Write-Host 'Testy podpisu: vše v pořádku.'

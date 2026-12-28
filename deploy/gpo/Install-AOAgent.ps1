# In a GPO startup script the agent reads configuration from HKLM.
# With -Server, prompt for a token for an interactive installation.
[CmdletBinding()]
param(
    [string]$Share,
    [ValidatePattern('^http://[a-zA-Z0-9._-]+(:[0-9]+)?/?$')]
    [string]$Server
)
$ErrorActionPreference = 'Stop'
if (!$Share) {
    $Share = $PSScriptRoot
    if (!(Test-Path -LiteralPath (Join-Path $Share 'ao-agent.exe'))) {
        $Share = "\\$((Get-CimInstance Win32_ComputerSystem).Domain)\NETLOGON\AIObservatory"
    }
}
$src = Join-Path $Share 'ao-agent.exe'
if (!(Test-Path -LiteralPath $src -PathType Leaf)) { throw "Chybí $src." }

# A local copy avoids holding a lock on the deployment share.
$tmp = Join-Path $env:TEMP ("ao-agent-" + [guid]::NewGuid().ToString('N') + '.exe')
$oldToken = $env:AO_TOKEN
try {
    Copy-Item -LiteralPath $src -Destination $tmp
    if ($Server) {
        $secret = Read-Host 'Token ze serveru' -AsSecureString
        if ($secret.Length -lt 16) { throw 'Token musí mít alespoň 16 znaků.' }
        $env:AO_TOKEN = [Net.NetworkCredential]::new('', $secret).Password
        & $tmp install --server $Server
    } else {
        & $tmp install
    }
    if ($LASTEXITCODE -ne 0) { throw "Instalace agenta selhala s kódem $LASTEXITCODE." }
} finally {
    $env:AO_TOKEN = $oldToken
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
}

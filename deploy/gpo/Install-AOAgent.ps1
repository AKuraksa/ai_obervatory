# In a GPO startup script the agent reads configuration from HKLM.
# With -Server, prompt for a token for an interactive installation.
#
# Run as SYSTEM (GPO startup script) it also registers the scheduled task
# "\AI Observatory\Update", which runs this script from the share at startup
# and every hour. A new ao-agent.exe on the share then reaches the stations
# within an hour, without a reboot and without reinstalling. An identical
# binary changes nothing. -NoTask skips the task.
#
# -Pin stores the SHA-256 fingerprint of the server certificate (ServerCertSha256)
# for an https:// server; it can also be set by Group Policy Preferences.
# The station key is created once by the agent and kept on every later run.
#
# -RequireSignature installs only an ao-agent.exe with a valid Authenticode
# signature that Windows trusts. -SignerThumbprint (SHA-1 thumbprint of the
# signing certificate, several separated by commas while a certificate is being
# replaced) also refuses a binary signed by anyone else and implies
# -RequireSignature. The check runs on the local copy that is then executed.
[CmdletBinding()]
param(
    [string]$Share,
    [ValidatePattern('^https?://[a-zA-Z0-9._-]+(:[0-9]+)?/?$')]
    [string]$Server,
    [ValidatePattern('^[0-9A-Fa-f: ]{64,95}$')]
    [string]$Pin,
    [switch]$NoTask,
    [switch]$RequireSignature,
    [ValidatePattern('^[0-9A-Fa-f:, ]+$')]
    [string[]]$SignerThumbprint
)
$ErrorActionPreference = 'Stop'
$signers = @($SignerThumbprint | ForEach-Object { $_ -split ',' } | ForEach-Object { ($_ -replace '[: ]', '').ToUpperInvariant() } | Where-Object { $_ })
foreach ($t in $signers) { if ($t -notmatch '^[0-9A-F]{40}$') { throw "Otisk certifikátu $t nemá 40 hex znaků (SHA-1)." } }
if ($signers) { $RequireSignature = $true }

# Throws unless the file is signed as required. A thumbprint mismatch is
# reported first, so a binary signed by someone else is named as such.
function Assert-AOSignature([string]$File, [string]$Shown) {
    $sig = Get-AuthenticodeSignature -LiteralPath $File
    $thumb = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { '' }
    if ($signers -and $thumb -and $thumb -notin $signers) {
        throw "Instalace odmítnuta (-RequireSignature): $Shown je podepsán jiným certifikátem ($($sig.SignerCertificate.Subject), otisk $thumb), očekáváno $($signers -join ', ')."
    }
    if ($sig.Status -ne 'Valid') {
        throw "Instalace odmítnuta (-RequireSignature): $Shown nemá platný podpis ($($sig.Status)). $($sig.StatusMessage)"
    }
    if ($signers -and !$thumb) { throw "Instalace odmítnuta (-RequireSignature): u $Shown chybí certifikát podpisu." }
}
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
    if ($RequireSignature) { Assert-AOSignature $tmp $src }
    $extra = @()
    if ($Pin) { $extra = @('--pin', ($Pin -replace '[: ]', '')) }
    if ($Server) {
        $secret = Read-Host 'Token ze serveru' -AsSecureString
        if ($secret.Length -lt 16) { throw 'Token musí mít alespoň 16 znaků.' }
        $env:AO_TOKEN = [Net.NetworkCredential]::new('', $secret).Password
        & $tmp install --server $Server @extra
    } else {
        & $tmp install @extra
    }
    if ($LASTEXITCODE -ne 0) { throw "Instalace agenta selhala s kódem $LASTEXITCODE." }
} finally {
    $env:AO_TOKEN = $oldToken
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
}

# Hourly update task, registered only by SYSTEM (the GPO startup context).
$isSystem = [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem
if ($isSystem -and !$Server -and !$NoTask) {
    $script = Join-Path $Share 'Install-AOAgent.ps1'
    if (!(Test-Path -LiteralPath $script -PathType Leaf)) { $script = $PSCommandPath }
    $taskPath = '\AI Observatory\'
    $taskName = 'Update'
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -Share `"$Share`""
    if ($Pin) { $arguments += " -Pin $($Pin -replace '[: ]', '')" }
    if ($signers) { $arguments += " -SignerThumbprint $($signers -join ',')" } elseif ($RequireSignature) { $arguments += ' -RequireSignature' }
    $existing = Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction SilentlyContinue
    $current = if ($existing) { ($existing.Actions | Select-Object -First 1).Arguments } else { $null }
    if ($current -ne $arguments) {
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
        $hourly = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1)
        $boot = New-ScheduledTaskTrigger -AtStartup
        $boot.Delay = 'PT5M'
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Action $action -Trigger $hourly, $boot `
            -Settings $settings -Principal $principal -Description 'AI Observatory: aktualizace agenta ze sdílené složky' -Force | Out-Null
    }
}

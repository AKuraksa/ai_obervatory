<#
  AI Observatory: instalace/aktualizace agenta.
  Použití: GPO > Konfigurace počítače > Zásady > Nastavení systému Windows > Skripty > Po spuštění
  (běží jako SYSTEM při startu počítače). Upravte tři proměnné níže.

  Skript je idempotentní: pokud je nainstalovaná stejná verze a konfigurace, nic nemění.
  Novou verzi nasadíte prostým přepsáním ao-agent.exe ve sdílené složce.
#>

# ---- upravte ---------------------------------------------------------------
$Share  = ""                                                # prázdné = \\<doména>\NETLOGON\AIObservatory
$Server = "http://ao-server.firma.local:8080"              # adresa serveru
$Token  = "SEM-VLOZTE-TOKEN-ZE-SERVERU"                     # AO_TOKEN z /etc/ai-observatory/server.env
$Interval = 15                                              # minuty mezi hlášeními
# ---------------------------------------------------------------------------

$ErrorActionPreference = 'Stop'
$logDir = Join-Path $env:ProgramData 'AIObservatory'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'install.log'

function Write-Log($msg) {
    "$(Get-Date -Format s) $msg" | Out-File -FilePath $log -Append -Encoding utf8
}

try {
    if (-not $Share) {
        $Share = "\\$((Get-CimInstance Win32_ComputerSystem).Domain)\NETLOGON\AIObservatory"
    }
    $src = Join-Path $Share 'ao-agent.exe'
    if (-not (Test-Path -LiteralPath $src)) {
        Write-Log "nenalezeno $src, končím"
        exit 0
    }
    # Spouštíme lokální kopii, aby se exe na sdílené složce nezamykalo.
    $tmp = Join-Path $env:TEMP 'ao-agent-setup.exe'
    Copy-Item -LiteralPath $src -Destination $tmp -Force
    $out = & $tmp install --server $Server --token $Token --interval $Interval 2>&1
    Write-Log "install (exit $LASTEXITCODE): $out"
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
} catch {
    Write-Log "chyba: $_"
}

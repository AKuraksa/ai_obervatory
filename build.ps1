# Windows x64 build and local installer. Run with powershell.exe -File .\build.ps1 ...
[CmdletBinding()]
param(
    [ValidateSet('Agent','Server','All','Test','Install')]
    [string]$Task = 'Agent',
    [string]$Server
)
$ErrorActionPreference = 'Stop'
$windows = 'x86_64-pc-windows-gnu'
$linux = 'x86_64-unknown-linux-musl'
$toolchain = "stable-$windows"
$tools = Join-Path $PSScriptRoot 'target\tools'

function Invoke-Checked([string]$Program) {
    & $Program @args
    if ($LASTEXITCODE -ne 0) { throw "$Program skončil s kódem $LASTEXITCODE." }
}

# The wheels contain native binaries. No Python installation is needed.
function Get-BuildTool([string]$Package, [string]$Hash, [string]$Exe) {
    $dir = Join-Path $tools $Hash.Substring(0,12)
    $marker = Join-Path $dir 'complete'
    if (!(Test-Path -LiteralPath $marker)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $archive = "$dir.whl"
        Write-Host "Stahuji $Exe..."
        Invoke-Checked curl.exe --fail --silent --show-error --retry 2 -o $archive "https://files.pythonhosted.org/packages/$Package"
        if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $Hash) { throw "Nesouhlasí SHA-256 pro $Exe." }
        Invoke-Checked tar.exe -xf $archive -C $dir
        Remove-Item -LiteralPath $archive
        New-Item -ItemType File -Path $marker | Out-Null
    }
    $binary = Get-ChildItem -LiteralPath $dir -Filter $Exe -Recurse -File | Select-Object -First 1
    if (!$binary) { throw "V balíčku chybí $Exe." }
    $env:Path = "$($binary.DirectoryName);$env:Path"
}

function Initialize-Build {
    New-Item -ItemType Directory -Force -Path $tools | Out-Null
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
    $env:Path = "$cargoHome\bin;$env:Path"
    if (!(Get-Command rustup.exe -ErrorAction SilentlyContinue)) {
        $init = Join-Path $tools 'rustup-init.exe'
        Invoke-Checked curl.exe --fail --silent --show-error --retry 2 -o $init 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe'
        Invoke-Checked $init -y --profile minimal --default-host $windows --default-toolchain stable --no-modify-path
    }
    if (!(rustup.exe toolchain list | Where-Object { $_ -like "$toolchain*" })) {
        Invoke-Checked rustup.exe toolchain install $toolchain --profile minimal
    }
    $env:RUSTUP_TOOLCHAIN = $toolchain
    if ($Task -in 'Server','All' -and !(rustup.exe target list --installed | Where-Object { $_ -eq $linux })) {
        Invoke-Checked rustup.exe target add $linux
    }
    Get-BuildTool 'c8/6c/2013114fa780f0cf490cdc98bdd5bf7dce706a5dbd86e50ec4132cf7d4b1/ziglang-0.17.1-py3-none-win_amd64.whl' '69c3dfc3aff6a297ec4017aa904782c0e450eb988982d7f675d83edce27526fb' 'zig.exe'
    Get-BuildTool '17/6b/147033ca601249c4c1a1041e5a39b8e390140b364c9435360763c6a11099/cargo_zigbuild-0.25.0-py3-none-win_amd64.whl' '08f308e4bb8dc4a935ec5327cfb427a6ee2431e92e15900731cc761726baad7a' 'cargo-zigbuild.exe'
}

if ($Task -eq 'Install') {
    if (!$Server -or $Server -notmatch '^http://[a-zA-Z0-9._-]+(:[0-9]+)?/?$') { throw 'Zadejte -Server http://NAZEV:8080.' }
    $who = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Instalaci spusťte jako správce.' }
}

$oldPath = $env:Path
$oldToolchain = $env:RUSTUP_TOOLCHAIN
$oldTarget = $env:CARGO_TARGET_DIR
Push-Location -LiteralPath $PSScriptRoot
try {
    $env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot 'target'
    Initialize-Build
    # Build identity shown in the dashboard and in `ao-agent status`.
    $commit = (git rev-parse --short HEAD 2>$null)
    if ($LASTEXITCODE -ne 0 -or !$commit) { $commit = 'src' } else {
        git diff --quiet HEAD 2>$null
        if ($LASTEXITCODE -ne 0) { $commit = "$commit-dirty" }
    }
    $env:AO_BUILD = "$commit.$([DateTime]::UtcNow.ToString('yyyyMMddTHHmm'))"
    Write-Host "Sestavuji verzi $env:AO_BUILD"
    if ($Task -eq 'Test') {
        Invoke-Checked cargo-zigbuild.exe test --locked --target $windows
        return
    }
    if ($Task -in 'Agent','All','Install') {
        Invoke-Checked cargo-zigbuild.exe zigbuild --release --locked --package ao-agent --target $windows
        New-Item -ItemType Directory -Force -Path release/windows | Out-Null
        Copy-Item -LiteralPath "target/$windows/release/ao-agent.exe" -Destination release/windows
        Copy-Item -LiteralPath deploy/gpo/Install-AOAgent.ps1,deploy/gpo/Uninstall-AOAgent.ps1 -Destination release/windows
        Compress-Archive -Path release/windows/ao-agent.exe,release/windows/Install-AOAgent.ps1,release/windows/Uninstall-AOAgent.ps1 -DestinationPath release/ai-observatory-agent-windows.zip -Force
        Write-Host 'Vytvořen release/ai-observatory-agent-windows.zip'
    }
    if ($Task -in 'Server','All') {
        Invoke-Checked cargo-zigbuild.exe zigbuild --release --locked --package ao-server --target $linux
        New-Item -ItemType Directory -Force -Path release/debian | Out-Null
        Copy-Item -LiteralPath "target/$linux/release/ao-server" -Destination release/debian
        Copy-Item -LiteralPath deploy/debian/install.sh,deploy/debian/uninstall.sh,deploy/debian/ai-observatory.service -Destination release/debian
        Invoke-Checked tar.exe -czf release/ai-observatory-server-debian.tar.gz -C release debian/ao-server debian/install.sh debian/uninstall.sh debian/ai-observatory.service
        Write-Host 'Vytvořen release/ai-observatory-server-debian.tar.gz'
    }
    if ($Task -eq 'All') {
        $items = 'ai-observatory-server-debian.tar.gz','ai-observatory-agent-windows.zip','windows/ao-agent.exe','debian/ao-server'
        $items | ForEach-Object {
            $hash = (Get-FileHash -LiteralPath "release/$_" -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $_"
        } | Set-Content -Encoding Ascii -LiteralPath release/SHA256SUMS
    }
    if ($Task -eq 'Install') {
        & .\release\windows\Install-AOAgent.ps1 -Server $Server
    }
} finally {
    $env:Path = $oldPath
    $env:RUSTUP_TOOLCHAIN = $oldToolchain
    $env:CARGO_TARGET_DIR = $oldTarget
    Remove-Item Env:AO_BUILD -ErrorAction SilentlyContinue
    Pop-Location
}

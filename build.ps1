# Windows x64 build and local installer. Run with powershell.exe -File .\build.ps1 ...
#
# Release builds are reproducible: one commit built with the same Rust, Zig and
# cargo-zigbuild gives byte-identical ao-agent.exe and ao-server in any folder and
# under any user account. Times come from the commit (SOURCE_DATE_EPOCH, also the
# PE header time stamp), paths are remapped to /build and /cargo. `Reproduce`
# builds the commit a second time in another folder and compares SHA256SUMS.
#
#   AO_RUST_TOOLCHAIN   Rust version, e.g. 1.101.0 (default stable); see release/sbom.json
#   AO_SIGN_PFX, AO_SIGN_PASSWORD, AO_SIGN_TIMESTAMP_URL
#                       sign ao-agent.exe (deploy/release/Sign-AOFile.ps1); without
#                       AO_SIGN_PFX the build stays unsigned
#   AO_TOOLS_DIR        folder with the downloaded Zig and cargo-zigbuild
[CmdletBinding()]
param(
    [ValidateSet('Agent','Server','All','Test','Install','Reproduce')]
    [string]$Task = 'Agent',
    [string]$Server
)
$ErrorActionPreference = 'Stop'
$windows = 'x86_64-pc-windows-gnu'
$linux = 'x86_64-unknown-linux-musl'
$rust = if ($env:AO_RUST_TOOLCHAIN) { $env:AO_RUST_TOOLCHAIN } else { 'stable' }
if ($rust -notmatch '^(stable|1\.[0-9]+\.[0-9]+)$') { throw 'AO_RUST_TOOLCHAIN musí být stable nebo verze, např. 1.101.0.' }
$toolchain = "$rust-$windows"
$tools = if ($env:AO_TOOLS_DIR) { $env:AO_TOOLS_DIR } else { Join-Path $PSScriptRoot 'target\tools' }

function Invoke-Checked([string]$Program) {
    & $Program @args
    if ($LASTEXITCODE -ne 0) { throw "$Program skončil s kódem $LASTEXITCODE." }
}

# git output, or $null outside a checkout (PowerShell 5.1 would turn stderr into an error).
function Get-Git {
    $ErrorActionPreference = 'Continue'
    $out = & git -C $PSScriptRoot @args 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    return $out
}

# Version text and time of the build, both from the commit, so two builds of one
# commit are identical. A source archive without .git takes AO_BUILD and
# SOURCE_DATE_EPOCH from the caller (Reproduce does that).
function Get-BuildIdentity {
    $commit = Get-Git rev-parse --short HEAD
    if ($commit) {
        $epoch = [long](Get-Git log -1 --format=%ct HEAD)
        $dirty = $null -ne (Get-Git status --porcelain --untracked-files=no)
        if ($dirty) { $commit = "$commit-dirty" }
        $stamp = [DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime.ToString('yyyyMMddTHHmm')
        return @{ Build = "$commit.$stamp"; Epoch = $epoch; Dirty = $dirty }
    }
    if ($env:AO_BUILD -and $env:SOURCE_DATE_EPOCH -match '^[0-9]+$') {
        return @{ Build = $env:AO_BUILD; Epoch = [long]$env:SOURCE_DATE_EPOCH; Dirty = $false }
    }
    $now = [DateTimeOffset]::UtcNow
    return @{ Build = "src.$($now.UtcDateTime.ToString('yyyyMMddTHHmm'))"; Epoch = $now.ToUnixTimeSeconds(); Dirty = $true }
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

# TimeDateStamp of the COFF header; the linker takes it from SOURCE_DATE_EPOCH.
function Get-PeTimestamp([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path)
    $pe = [BitConverter]::ToInt32($b, 0x3c)
    if ([Text.Encoding]::ASCII.GetString($b, $pe, 4) -ne "PE`0`0") { throw "$Path není soubor PE." }
    return [BitConverter]::ToUInt32($b, $pe + 8)
}

# ZIP with fixed entry order and time: DOS time has no zone, the UTC time of the
# commit is stored, so the archive does not depend on the build machine's clock or zone.
function New-ReleaseZip([string]$Path, [string[]]$Files, [long]$Epoch) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $full = Join-Path $PSScriptRoot $Path
    Remove-Item -LiteralPath $full -ErrorAction SilentlyContinue
    $time = [DateTimeOffset]::FromUnixTimeSeconds($Epoch)
    $zip = [IO.Compression.ZipFile]::Open($full, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($f in $Files) {
            $entry = $zip.CreateEntry((Split-Path -Leaf $f), [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $time
            $in = [IO.File]::OpenRead((Join-Path $PSScriptRoot $f))
            $out = $entry.Open()
            try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
        }
    } finally { $zip.Dispose() }
}

# Hash lines in the form of sha256sum, LF line ends, so `sha256sum -c` works on Debian.
function Write-Sha256Sums([string[]]$Items) {
    $lines = foreach ($item in $Items) {
        "$((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot "release/$item") -Algorithm SHA256).Hash.ToLowerInvariant())  $item"
    }
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'release/SHA256SUMS'), (($lines -join "`n") + "`n"), [Text.Encoding]::ASCII)
}

function Read-Sha256Sums([string]$Path) {
    $sums = [ordered]@{}
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        if ($line -match '^([0-9a-f]{64})  (.+)$') { $sums[$Matches[2]] = $Matches[1] }
    }
    return $sums
}

if ($Task -eq 'Install') {
    if (!$Server -or $Server -notmatch '^http://[a-zA-Z0-9._-]+(:[0-9]+)?/?$') { throw 'Zadejte -Server http://NAZEV:8080.' }
    $who = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Instalaci spusťte jako správce.' }
}

$identity = Get-BuildIdentity

# Two builds of the committed tree: here and from `git archive` in a temporary
# folder with another path. Signing is off for both, the comparison covers the
# unsigned files.
if ($Task -eq 'Reproduce') {
    if ($identity.Dirty) { throw 'Reproduce sestavuje commit. Nejdřív změny commitněte nebo zahoďte (git status).' }
    $copy = Join-Path ([IO.Path]::GetTempPath()) ("ao-repro-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $saved = @{}
    'AO_SIGN_PFX','AO_TOOLS_DIR','AO_BUILD','SOURCE_DATE_EPOCH','GIT_CEILING_DIRECTORIES' | ForEach-Object { $saved[$_] = [Environment]::GetEnvironmentVariable($_) }
    try {
        $env:AO_SIGN_PFX = $null
        $env:AO_TOOLS_DIR = $tools
        Write-Host "1/2: sestavení v $PSScriptRoot"
        Invoke-Checked powershell.exe -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath All
        New-Item -ItemType Directory -Path $copy | Out-Null
        Invoke-Checked git -C $PSScriptRoot archive --format=tar -o "$copy.tar" HEAD
        Invoke-Checked tar.exe -xf "$copy.tar" -C $copy
        $env:AO_BUILD = $identity.Build
        $env:SOURCE_DATE_EPOCH = "$($identity.Epoch)"
        $env:GIT_CEILING_DIRECTORIES = Split-Path -Parent $copy
        Write-Host "2/2: sestavení v $copy"
        Invoke-Checked powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $copy 'build.ps1') All
        $first = Read-Sha256Sums (Join-Path $PSScriptRoot 'release/SHA256SUMS')
        $second = Read-Sha256Sums (Join-Path $copy 'release/SHA256SUMS')
        $different = 0
        foreach ($name in $first.Keys) {
            $same = $second[$name] -eq $first[$name]
            if (!$same) { $different++ }
            Write-Host ("{0,-6} {1}  {2}" -f $(if ($same) { 'shoda' } else { 'ROZDÍL' }), $first[$name], $name)
        }
        if ($first.Count -ne $second.Count) { $different++; Write-Host "ROZDÍL počet souborů: $($first.Count) a $($second.Count)" }
        $pe = 'release/windows/ao-agent.exe'
        Write-Host "Časové razítko PE: $(Get-PeTimestamp (Join-Path $PSScriptRoot $pe)) a $(Get-PeTimestamp (Join-Path $copy $pe)), commit $($identity.Epoch)"
        if ($different) { throw "Sestavení $($identity.Build) se liší v $different souborech." }
        Write-Host "Sestavení $($identity.Build) je reprodukovatelné: $($first.Count) souborů bajtově shodných."
    } finally {
        foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
        Remove-Item -LiteralPath $copy, "$copy.tar" -Recurse -Force -ErrorAction SilentlyContinue
    }
    return
}

$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
$oldPath = $env:Path
$oldToolchain = $env:RUSTUP_TOOLCHAIN
$oldTarget = $env:CARGO_TARGET_DIR
$oldFlags = $env:CARGO_ENCODED_RUSTFLAGS
$oldEpoch = $env:SOURCE_DATE_EPOCH
Push-Location -LiteralPath $PSScriptRoot
try {
    $env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot 'target'
    Initialize-Build
    # Build identity shown in the dashboard and in `ao-agent status`.
    $env:AO_BUILD = $identity.Build
    $env:SOURCE_DATE_EPOCH = "$($identity.Epoch)"
    Write-Host "Sestavuji verzi $env:AO_BUILD"
    if ($Task -eq 'Test') {
        Invoke-Checked cargo-zigbuild.exe test --locked --target $windows
        # Signature checks of Install-AOAgent.ps1 on a synthetic unsigned PE.
        Invoke-Checked cargo-zigbuild.exe zigbuild --locked --package ao-buildtools --target $windows
        & (Join-Path $PSScriptRoot 'deploy/release/Test-ReleaseTrust.ps1') -UnsignedPe "target/$windows/debug/ao-buildtools.exe"
        return
    }
    # Panic messages carry source paths: the user's cargo folder and the checkout
    # become fixed names. The list is separated by 0x1f because paths may contain spaces.
    $remap = @("--remap-path-prefix=$((Resolve-Path -LiteralPath $cargoHome).ProviderPath)=/cargo", "--remap-path-prefix=$PSScriptRoot=/build")
    $env:CARGO_ENCODED_RUSTFLAGS = $remap -join [char]0x1f
    if ($Task -in 'Agent','All','Install') {
        Invoke-Checked cargo-zigbuild.exe zigbuild --release --locked --package ao-agent --target $windows
        New-Item -ItemType Directory -Force -Path release/windows | Out-Null
        $agent = 'release/windows/ao-agent.exe'
        Copy-Item -LiteralPath "target/$windows/release/ao-agent.exe" -Destination $agent
        $stamp = Get-PeTimestamp (Join-Path $PSScriptRoot $agent)
        if ($stamp -ne $identity.Epoch) { throw "Časové razítko PE v ao-agent.exe je $stamp, ne čas commitu $($identity.Epoch). Linker nerespektoval SOURCE_DATE_EPOCH." }
        Remove-Item -LiteralPath release/windows/ao-agent-unsigned.exe -ErrorAction SilentlyContinue
        if ($env:AO_SIGN_PFX) {
            # The unsigned copy is what a rebuild of the commit reproduces.
            Copy-Item -LiteralPath $agent -Destination release/windows/ao-agent-unsigned.exe
            & (Join-Path $PSScriptRoot 'deploy/release/Sign-AOFile.ps1') -Path $agent
        }
        Copy-Item -LiteralPath deploy/gpo/Install-AOAgent.ps1,deploy/gpo/Uninstall-AOAgent.ps1 -Destination release/windows
        New-ReleaseZip 'release/ai-observatory-agent-windows.zip' @($agent, 'release/windows/Install-AOAgent.ps1', 'release/windows/Uninstall-AOAgent.ps1') $identity.Epoch
        Write-Host 'Vytvořen release/ai-observatory-agent-windows.zip'
    }
    if ($Task -in 'Server','All') {
        Invoke-Checked cargo-zigbuild.exe zigbuild --release --locked --package ao-server --target $linux
        New-Item -ItemType Directory -Force -Path release/debian | Out-Null
        Copy-Item -LiteralPath "target/$linux/release/ao-server" -Destination release/debian
        Copy-Item -LiteralPath deploy/debian/install.sh,deploy/debian/uninstall.sh,deploy/debian/ai-observatory.service -Destination release/debian
        $files = 'debian/ao-server','debian/install.sh','debian/uninstall.sh','debian/ai-observatory.service'
        $time = [DateTimeOffset]::FromUnixTimeSeconds($identity.Epoch).UtcDateTime
        $files | ForEach-Object { (Get-Item -LiteralPath "release/$_").LastWriteTimeUtc = $time }
        Invoke-Checked tar.exe --format ustar --options 'gzip:!timestamp' --uid 0 --gid 0 --uname root --gname root -czf release/ai-observatory-server-debian.tar.gz -C release @files
        Write-Host 'Vytvořen release/ai-observatory-server-debian.tar.gz'
    }
    if ($Task -eq 'All') {
        # SBOM of every package in Cargo.lock, with the tools that built them.
        $env:CARGO_ENCODED_RUSTFLAGS = $oldFlags
        Invoke-Checked cargo-zigbuild.exe zigbuild --locked --package ao-buildtools --target $windows
        $rustc = (rustc.exe -V) -replace '^rustc ', ''
        $zig = (zig.exe version)
        $zigbuild = (cargo-zigbuild.exe --version) -replace '^cargo-zigbuild ', ''
        Invoke-Checked "target/$windows/debug/ao-buildtools.exe" sbom $PSScriptRoot release/sbom.json --tool "rustc=$rustc" --tool "zig=$zig" --tool "cargo-zigbuild=$zigbuild"
        $items = 'ai-observatory-server-debian.tar.gz','ai-observatory-agent-windows.zip','windows/ao-agent.exe'
        if ($env:AO_SIGN_PFX) { $items += 'windows/ao-agent-unsigned.exe' }
        $items += 'windows/Install-AOAgent.ps1','windows/Uninstall-AOAgent.ps1','debian/ao-server','sbom.json'
        Write-Sha256Sums $items
        Write-Host "Vytvořen release/SHA256SUMS a release/sbom.json ($env:AO_BUILD)"
    }
    if ($Task -eq 'Install') {
        & .\release\windows\Install-AOAgent.ps1 -Server $Server
    }
} finally {
    $env:Path = $oldPath
    $env:RUSTUP_TOOLCHAIN = $oldToolchain
    $env:CARGO_TARGET_DIR = $oldTarget
    $env:CARGO_ENCODED_RUSTFLAGS = $oldFlags
    $env:SOURCE_DATE_EPOCH = $oldEpoch
    Remove-Item Env:AO_BUILD -ErrorAction SilentlyContinue
    Pop-Location
}

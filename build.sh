#!/usr/bin/env bash
# Build from a checkout or source ZIP. Never package the whole working directory.
#
# Release builds are reproducible on Debian: one commit with the same Rust,
# musl-tools and mingw-w64 gives byte-identical ao-server and ao-agent.exe in any
# folder. Times come from the commit (SOURCE_DATE_EPOCH), paths are remapped to
# /build and /cargo. `reproduce` builds the commit again in a temporary folder
# and compares SHA256SUMS. Builds on Windows (Zig) differ from Debian (gcc).
# AO_RUST_TOOLCHAIN selects the Rust version, e.g. 1.101.0 (see release/sbom.json).
set -euo pipefail
cd "$(dirname "$0")"

case "$(uname -s)" in
    MINGW*|MSYS*) exec powershell.exe -NoProfile -File ./build.ps1 "${1:-All}" ;;
esac
task=${1:-server}
case "$task" in
    server|install|update|test|reproduce) ;;
    *) echo "Použití: bash build.sh [server|install [port]|update|test|reproduce]" >&2
       echo "  update = git pull + sestavení + záloha databáze + instalace; hesla a port zůstanou" >&2
       echo "  reproduce = sestaví commit podruhé v jiné složce a porovná SHA256SUMS" >&2
       exit 2 ;;
esac
if [[ "$task" = update ]]; then
    if [[ -d .git ]] || git rev-parse --git-dir >/dev/null 2>&1; then
        git pull --ff-only
    else
        echo "Nejde o git checkout, přeskakuji git pull." >&2
    fi
    # The packaged installer backs up the existing database before replacing the server.
    task=install
fi
port=${2:-8080}
if [[ "$task" = install ]] && { [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || ((port > 65535)); }; then
    echo "Port musí být číslo od 1 do 65535." >&2
    exit 2
fi
if [[ "$(uname -sm)" != 'Linux x86_64' || ! -f /etc/debian_version ]]; then
    echo "Skript vyžaduje Debian amd64. Ve Windows použijte build.ps1." >&2
    exit 1
fi

# Build identity shown in the dashboard and in `ao-agent status`: the commit and
# its time. A source archive without .git takes AO_BUILD and SOURCE_DATE_EPOCH
# from the caller (reproduce does that).
dirty=0
if commit=$(git rev-parse --short HEAD 2>/dev/null); then
    epoch=$(git log -1 --format=%ct HEAD)
    if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then commit="$commit-dirty"; dirty=1; fi
    build="$commit.$(date -u -d "@$epoch" +%Y%m%dT%H%M)"
elif [[ -n "${AO_BUILD:-}" && "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]]; then
    build=$AO_BUILD
    epoch=$SOURCE_DATE_EPOCH
else
    epoch=$(date -u +%s)
    build="src.$(date -u -d "@$epoch" +%Y%m%dT%H%M)"
    dirty=1
fi
export AO_BUILD=$build SOURCE_DATE_EPOCH=$epoch

if [[ "$task" = reproduce ]]; then
    if (( dirty )); then
        echo "reproduce sestavuje commit. Nejdřív změny commitněte nebo zahoďte (git status)." >&2
        exit 1
    fi
    copy=$(mktemp -d)
    trap 'rm -rf -- "$copy"' EXIT
    echo "1/2: sestavení v $PWD"
    bash ./build.sh server
    git archive --format=tar HEAD | tar -x -C "$copy"
    echo "2/2: sestavení v $copy"
    GIT_CEILING_DIRECTORIES=$(dirname "$copy") bash "$copy/build.sh" server
    if diff -u release/SHA256SUMS "$copy/release/SHA256SUMS"; then
        echo "Sestavení $AO_BUILD je reprodukovatelné: $(wc -l < release/SHA256SUMS) souborů bajtově shodných."
    else
        echo "Sestavení $AO_BUILD se liší (výše)." >&2
        exit 1
    fi
    exit 0
fi

admin=()
if (( EUID != 0 )); then admin=(sudo); fi
packages=(build-essential ca-certificates curl openssl)
# mingw-w64 builds the Windows agent here, so one Debian checkout produces both programs.
if [[ "$task" != test ]]; then packages+=(musl-tools gcc-mingw-w64-x86-64); fi
missing=()
for package in "${packages[@]}"; do
    if [[ "$(dpkg-query -W -f='${Status}' "$package" 2>/dev/null || true)" != "install ok installed" ]]; then
        missing+=("$package")
    fi
done
if (( ${#missing[@]} )); then
    "${admin[@]}" apt-get update
    "${admin[@]}" apt-get install -y --no-install-recommends "${missing[@]}"
fi

cargo_home=${CARGO_HOME:-$HOME/.cargo}
export PATH="$cargo_home/bin:$PATH"
export CARGO_TARGET_DIR="$PWD/target"
if ! command -v rustup >/dev/null; then
    installer=$(mktemp)
    trap 'rm -f -- "$installer"' EXIT
    curl -fsSL --proto '=https' --proto-redir '=https' https://sh.rustup.rs -o "$installer"
    sh "$installer" -y --profile minimal --default-toolchain stable --no-modify-path
fi
export RUSTUP_TOOLCHAIN=${AO_RUST_TOOLCHAIN:-stable}
if [[ ! "$RUSTUP_TOOLCHAIN" =~ ^(stable|1\.[0-9]+\.[0-9]+)$ ]]; then
    echo "AO_RUST_TOOLCHAIN musí být stable nebo verze, např. 1.101.0." >&2
    exit 2
fi
if ! rustup toolchain list | grep -q "^$RUSTUP_TOOLCHAIN-"; then
    rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal
fi
echo "Sestavuji verzi $AO_BUILD"
if [[ "$task" = test ]]; then
    exec cargo test --locked -p ao-server -p ao-proto -p ao-buildtools
fi

# Panic messages carry source paths: the cargo folder and the checkout become
# fixed names. The list is separated by 0x1f because paths may contain spaces.
remap="--remap-path-prefix=$cargo_home=/cargo"$'\x1f'"--remap-path-prefix=$PWD=/build"
target=x86_64-unknown-linux-musl
if ! rustup target list --installed | grep -Fxq "$target"; then
    rustup target add "$target"
fi
CARGO_ENCODED_RUSTFLAGS=$remap CC_x86_64_unknown_linux_musl=musl-gcc cargo build --locked --release -p ao-server --target "$target"
rm -rf release/debian release/SHA256SUMS release/sbom.json
mkdir -p release/debian
install -m 755 "target/$target/release/ao-server" deploy/debian/{install,uninstall}.sh release/debian/
install -m 644 deploy/debian/ai-observatory.service release/debian/
# Host tool for the PE check and the SBOM; a failure only skips them.
tools_ok=0
cargo build --locked -p ao-buildtools && tools_ok=1

# The Windows agent is optional for the server: a failure is reported, not fatal.
wintarget=x86_64-pc-windows-gnu
agent_ok=0
if rustup target list --installed | grep -Fxq "$wintarget" || rustup target add "$wintarget"; then
    # TLS (ring) compiles C and assembly for the agent, also with mingw.
    if CARGO_ENCODED_RUSTFLAGS=$remap CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
        CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
        cargo build --locked --release -p ao-agent --target "$wintarget"; then
        mkdir -p release/debian/agent
        install -m 644 "target/$wintarget/release/ao-agent.exe" deploy/gpo/{Install,Uninstall}-AOAgent.ps1 release/debian/agent/
        printf '%s\n' "$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)+$AO_BUILD" > release/debian/agent/ao-agent.version
        agent_ok=1
        # The PE header carries a link time; binutils takes SOURCE_DATE_EPOCH.
        if (( tools_ok )) && stamp=$(target/debug/ao-buildtools pe-timestamp release/debian/agent/ao-agent.exe) \
            && [[ "$stamp" != "$SOURCE_DATE_EPOCH" ]]; then
            echo "UPOZORNĚNÍ: časové razítko PE v ao-agent.exe je $stamp, ne čas commitu $SOURCE_DATE_EPOCH; agent není reprodukovatelný." >&2
        fi
    fi
fi
(( agent_ok )) || echo "UPOZORNĚNÍ: agenta pro Windows se nepodařilo sestavit, server se nainstaluje bez něj." >&2
tar -C release --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf - debian \
    | gzip -n > release/ai-observatory-server-debian.tar.gz
sums=(ai-observatory-server-debian.tar.gz debian/ao-server)
(( agent_ok )) && sums+=(debian/agent/ao-agent.exe)
if (( tools_ok )); then
    version_of() { dpkg-query -W -f='${Version}' "$1" 2>/dev/null || echo "?"; }
    if target/debug/ao-buildtools sbom "$PWD" release/sbom.json --tool "rustc=$(rustc -V | sed 's/^rustc //')" \
        --tool "musl-tools=$(version_of musl-tools)" --tool "gcc-mingw-w64-x86-64=$(version_of gcc-mingw-w64-x86-64)"; then
        sums+=(sbom.json)
    else
        echo "UPOZORNĚNÍ: SBOM se nepodařilo vytvořit." >&2
    fi
fi
(cd release && sha256sum "${sums[@]}" > SHA256SUMS)
echo "Vytvořen release/ai-observatory-server-debian.tar.gz a release/SHA256SUMS ($AO_BUILD)"
if [[ "$task" = install ]]; then
    exec "${admin[@]}" bash "$PWD/release/debian/install.sh" "$port"
fi

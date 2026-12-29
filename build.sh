#!/usr/bin/env bash
# Build from a checkout or source ZIP. Never package the whole working directory.
set -euo pipefail
cd "$(dirname "$0")"

case "$(uname -s)" in
    MINGW*|MSYS*) exec powershell.exe -NoProfile -File ./build.ps1 "${1:-All}" ;;
esac
task=${1:-server}
case "$task" in
    server|install|update|test) ;;
    *) echo "Použití: bash build.sh [server|install [port]|update|test]" >&2
       echo "  update = git pull + sestavení + instalace; data, hesla a port zůstanou" >&2
       exit 2 ;;
esac
if [[ "$task" = update ]]; then
    if [[ -d .git ]] || git rev-parse --git-dir >/dev/null 2>&1; then
        git pull --ff-only
    else
        echo "Nejde o git checkout, přeskakuji git pull." >&2
    fi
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

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export CARGO_TARGET_DIR="$PWD/target"
if ! command -v rustup >/dev/null; then
    installer=$(mktemp)
    trap 'rm -f -- "$installer"' EXIT
    curl -fsSL --proto '=https' --proto-redir '=https' https://sh.rustup.rs -o "$installer"
    sh "$installer" -y --profile minimal --default-toolchain stable --no-modify-path
fi
if ! rustup toolchain list | grep -q '^stable-'; then
    rustup toolchain install stable --profile minimal
fi
export RUSTUP_TOOLCHAIN=stable
# Build identity shown in the dashboard and in `ao-agent status`.
if build=$(git rev-parse --short HEAD 2>/dev/null); then
    git diff --quiet HEAD 2>/dev/null || build="$build-dirty"
else
    build=src
fi
export AO_BUILD="$build.$(date -u +%Y%m%dT%H%M)"
echo "Sestavuji verzi $AO_BUILD"
if [[ "$task" = test ]]; then
    exec cargo test --locked -p ao-server -p ao-proto
fi

target=x86_64-unknown-linux-musl
if ! rustup target list --installed | grep -Fxq "$target"; then
    rustup target add "$target"
fi
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --locked --release -p ao-server --target "$target"
rm -rf release/debian
mkdir -p release/debian
install -m 755 "target/$target/release/ao-server" deploy/debian/{install,uninstall}.sh release/debian/
install -m 644 deploy/debian/ai-observatory.service release/debian/

# The Windows agent is optional for the server: a failure is reported, not fatal.
wintarget=x86_64-pc-windows-gnu
agent_ok=0
if rustup target list --installed | grep -Fxq "$wintarget" || rustup target add "$wintarget"; then
    # TLS (ring) compiles C and assembly for the agent, also with mingw.
    if CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
        CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
        cargo build --locked --release -p ao-agent --target "$wintarget"; then
        mkdir -p release/debian/agent
        install -m 644 "target/$wintarget/release/ao-agent.exe" deploy/gpo/{Install,Uninstall}-AOAgent.ps1 release/debian/agent/
        printf '%s\n' "$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)+$AO_BUILD" > release/debian/agent/ao-agent.version
        agent_ok=1
    fi
fi
(( agent_ok )) || echo "UPOZORNĚNÍ: agenta pro Windows se nepodařilo sestavit, server se nainstaluje bez něj." >&2
tar -C release -czf release/ai-observatory-server-debian.tar.gz --owner=0 --group=0 debian
echo "Vytvořen release/ai-observatory-server-debian.tar.gz ($AO_BUILD)"
if [[ "$task" = install ]]; then
    exec "${admin[@]}" bash "$PWD/release/debian/install.sh" "$port"
fi

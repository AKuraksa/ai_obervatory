#!/usr/bin/env bash
# Build from a checkout or source ZIP. Never package the whole working directory.
set -euo pipefail
cd "$(dirname "$0")"

case "$(uname -s)" in
    MINGW*|MSYS*) exec powershell.exe -NoProfile -File ./build.ps1 "${1:-All}" ;;
esac
task=${1:-server}
case "$task" in
    server|install|test) ;;
    *) echo "Použití: bash build.sh [server|install [port]|test]" >&2; exit 2 ;;
esac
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
packages=(build-essential ca-certificates curl)
if [[ "$task" != test ]]; then packages+=(musl-tools); fi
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
if [[ "$task" = test ]]; then
    exec cargo test --locked -p ao-server -p ao-proto
fi

target=x86_64-unknown-linux-musl
if ! rustup target list --installed | grep -Fxq "$target"; then
    rustup target add "$target"
fi
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --locked --release -p ao-server --target "$target"
mkdir -p release/debian
install -m 755 "target/$target/release/ao-server" deploy/debian/{install,uninstall}.sh release/debian/
install -m 644 deploy/debian/ai-observatory.service release/debian/
tar -C release -czf release/ai-observatory-server-debian.tar.gz --owner=0 --group=0 \
    debian/{ao-server,install.sh,uninstall.sh,ai-observatory.service}
echo "Vytvořen release/ai-observatory-server-debian.tar.gz"
if [[ "$task" = install ]]; then
    exec "${admin[@]}" bash "$PWD/release/debian/install.sh" "$port"
fi

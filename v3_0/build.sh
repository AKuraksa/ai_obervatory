#!/bin/bash
# Sestaví agenta (Windows x64) a server (Linux x64, statický) a připraví balíčky do release/.
# Potřebuje: rustup (cíle x86_64-pc-windows-gnu a x86_64-unknown-linux-musl), zig a cargo-zigbuild
#   pip install ziglang cargo-zigbuild
set -euo pipefail
cd "$(dirname "$0")"

cargo zigbuild --release -p ao-agent --target x86_64-pc-windows-gnu
cargo zigbuild --release -p ao-server --target x86_64-unknown-linux-musl

rm -rf release && mkdir -p release/windows release/debian
cp target/x86_64-pc-windows-gnu/release/ao-agent.exe release/windows/
cp deploy/gpo/*.ps1 release/windows/
cp target/x86_64-unknown-linux-musl/release/ao-server release/debian/
cp deploy/debian/install.sh deploy/debian/uninstall.sh deploy/debian/ai-observatory.service release/debian/
chmod 755 release/debian/ao-server release/debian/*.sh

tar -C release -czf release/ai-observatory-server-debian.tar.gz --owner=0 --group=0 --mode='u+rwX,go+rX' debian
(cd release/windows && zip -q -r ../ai-observatory-agent-windows.zip . 2>/dev/null) || \
    powershell -NoProfile -Command "Compress-Archive -Force -Path release/windows/* -DestinationPath release/ai-observatory-agent-windows.zip"
(cd release && sha256sum ai-observatory-server-debian.tar.gz ai-observatory-agent-windows.zip windows/ao-agent.exe debian/ao-server > SHA256SUMS)
cat release/SHA256SUMS

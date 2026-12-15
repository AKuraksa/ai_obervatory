#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -s)" == Linux && "$(dpkg --print-architecture)" == amd64 ]] || { echo "Debian 13 amd64 required"; exit 1; }
if [[ -d offline/registry ]]; then
    file=registry/cache/index.crates.io-1949cf8c6b5b557f/libc-0.2.191.crate
    target="$PWD/offline/$file"
    for src in "$target" "$PWD/libc-0.2.191.crate" "${CARGO_HOME:-$HOME/.cargo}/$file"; do
        if [[ -f "$src" ]] && [[ "$(sha256sum "$src" | cut -d' ' -f1)" == 65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a ]]; then
            [[ "$src" == "$target" ]] || cp -- "$src" "$target"
            break
        fi
    done
    [[ -f "$target" ]] || { echo "Missing libc-0.2.191.crate. Place the verified crate beside Cargo.toml."; exit 1; }
    echo "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a  $target" | sha256sum --check
    export CARGO_HOME="$PWD/offline"
fi
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/target"
cargo build --offline --locked --release --no-default-features --features server --bin ao-server
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
pkg="$work/ao"
install -d -m755 "$pkg/DEBIAN" "$pkg/usr/lib/systemd/system" "$pkg/usr/lib/ai-observatory" "$pkg/usr/sbin" "$pkg/usr/share/doc/ai-observatory-server"
install -m755 target/release/ao-server debian/wait-db "$pkg/usr/lib/ai-observatory/"
install -m755 debian/setup.py "$pkg/usr/sbin/ao-setup"
install -m644 debian/*.service "$pkg/usr/lib/systemd/system/"
install -m644 LICENSE THIRD_PARTY_NOTICES.md debian/README.md "$pkg/usr/share/doc/ai-observatory-server/"
install -m644 debian/control "$pkg/DEBIAN/"
install -m755 debian/postinst debian/prerm "$pkg/DEBIAN/"
dpkg-deb --root-owner-group --build "$pkg" ./ai-observatory-server_2.0.0~m04-1_amd64.deb
dpkg-deb --info ./ai-observatory-server_2.0.0~m04-1_amd64.deb

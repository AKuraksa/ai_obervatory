#!/bin/bash
# Instalace AI Observatory serveru na Debian (12/13, amd64).
# Použití:  sudo ./install.sh [PORT]        (výchozí port 8080)
# Opakované spuštění aktualizuje binárku a zachová data i hesla.
set -euo pipefail

PORT="${1:-8080}"
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="$HERE/ao-server"
[ "$(id -u)" -eq 0 ] || { echo "Spusťte přes sudo."; exit 1; }
[ -f "$BIN" ] || { echo "Chybí $BIN (má ležet vedle install.sh)."; exit 1; }

id ai-observatory >/dev/null 2>&1 || useradd --system --home-dir /var/lib/ai-observatory --shell /usr/sbin/nologin ai-observatory
install -d -o ai-observatory -g ai-observatory -m 750 /var/lib/ai-observatory
install -d -m 750 -g ai-observatory /etc/ai-observatory

systemctl stop ai-observatory 2>/dev/null || true
install -m 755 "$BIN" /usr/local/bin/ao-server

ENV=/etc/ai-observatory/server.env
if [ ! -f "$ENV" ]; then
    gen() { tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"; }
    cat > "$ENV" <<CONF
AO_LISTEN=0.0.0.0:$PORT
AO_DB=/var/lib/ai-observatory/ao.db
AO_TOKEN=$(gen 32)
AO_ADMIN_USER=admin
AO_ADMIN_PASSWORD=$(gen 16)
AO_RETENTION_DAYS=180
CONF
    chmod 640 "$ENV"
    chgrp ai-observatory "$ENV"
    echo "Vytvořena konfigurace $ENV"
fi

install -m 644 "$HERE/ai-observatory.service" /etc/systemd/system/ai-observatory.service
systemctl daemon-reload
systemctl enable --now ai-observatory
sleep 1
systemctl --no-pager --lines=3 status ai-observatory || true

# shellcheck disable=SC1090
. "$ENV"
IP="$(hostname -I | awk '{print $1}')"
PORT="${AO_LISTEN##*:}"
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    ufw allow "$PORT"/tcp >/dev/null && echo "ufw: povolen port $PORT/tcp"
fi
cat <<INFO

=====================================================================
 AI Observatory server běží.
   Nástěnka:  http://$IP:$PORT/        (uživatel $AO_ADMIN_USER, heslo $AO_ADMIN_PASSWORD)
   Token pro agenty: $AO_TOKEN

 Test ze stanice (PowerShell jako správce):
   .\\ao-agent.exe send --server http://$IP:$PORT --token $AO_TOKEN
 Instalace služby:
   .\\ao-agent.exe install --server http://$IP:$PORT --token $AO_TOKEN

 Hesla jsou v $ENV. Logy: journalctl -u ai-observatory -f
=====================================================================
INFO

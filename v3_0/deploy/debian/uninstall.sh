#!/bin/bash
# Odinstalace serveru. S parametrem --purge smaže i databázi a konfiguraci.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Spusťte přes sudo."; exit 1; }
systemctl disable --now ai-observatory 2>/dev/null || true
rm -f /etc/systemd/system/ai-observatory.service /usr/local/bin/ao-server
systemctl daemon-reload
if [ "${1:-}" = "--purge" ]; then
    rm -rf /var/lib/ai-observatory /etc/ai-observatory
    userdel ai-observatory 2>/dev/null || true
    echo "Server, data i konfigurace odstraněny."
else
    echo "Server odstraněn. Data zůstala v /var/lib/ai-observatory, konfigurace v /etc/ai-observatory."
fi

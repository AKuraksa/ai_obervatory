#!/usr/bin/env bash
# Install from a source checkout or a packaged Debian directory.
set -euo pipefail
port=${1:-8080}
if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || ((port > 65535)); then
    echo "Port musí být číslo od 1 do 65535." >&2
    exit 2
fi
here="$(cd "$(dirname "$0")" && pwd)"
if [[ -f "$here/../../server/Cargo.toml" && -f "$here/../../build.sh" && "$here" == */deploy/debian ]]; then
    exec bash "$here/../../build.sh" install "$port"
fi
[[ -f "$here/ao-server" && -f "$here/ai-observatory.service" ]] || { echo "Neúplný balíček serveru." >&2; exit 1; }
(( EUID == 0 )) || { echo "Spusťte přes sudo." >&2; exit 1; }
[[ -d /run/systemd/system ]] || { echo "Instalace vyžaduje systemd." >&2; exit 1; }

id ai-observatory >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/ai-observatory --shell /usr/sbin/nologin ai-observatory
install -d -o ai-observatory -g ai-observatory -m 750 /var/lib/ai-observatory
install -d -m 750 -g ai-observatory /etc/ai-observatory
config=/etc/ai-observatory/server.env
if [[ ! -f "$config" ]]; then
    token=$(od -An -N 24 -tx1 /dev/urandom | tr -d ' \n')
    password=$(od -An -N 16 -tx1 /dev/urandom | tr -d ' \n')
    (
        umask 077
        cat > "$config" <<CONF
AO_LISTEN=0.0.0.0:$port
AO_DB=/var/lib/ai-observatory/ao.db
AO_TOKEN=$token
AO_ADMIN_USER=admin
AO_ADMIN_PASSWORD=$password
AO_RETENTION_DAYS=180
# AO_TELEGRAM_BOT_TOKEN=123456:EXAMPLE
# AO_TELEGRAM_CHAT_ID=-1001234567890
# AO_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/EXAMPLE
# AO_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/EXAMPLE
# AO_TEAMS_WEBHOOK_URL=https://example.invalid/teams
# AO_WEBHOOK_URL=https://example.invalid/webhook
# AO_NOTIFY_DETAIL=hosts
# AO_NOTIFY_BATCH=60
# AO_WEBHOOK_MIN=high
# AO_DAILY_DIGEST=08:00
# AO_DASHBOARD_URL=http://SERVER:$port
CONF
    )
else
    echo "Zachovávám konfiguraci včetně původního portu."
fi

install -m 755 "$here/ao-server" /usr/local/bin/ao-server.new
mv -f /usr/local/bin/ao-server.new /usr/local/bin/ao-server
# Agent build offered on the dashboard (/download/...); replaced on every update.
if [[ -f "$here/agent/ao-agent.exe" ]]; then
    install -d -m 755 /usr/local/share/ai-observatory
    install -m 644 "$here"/agent/{ao-agent.exe,ao-agent.version,Install-AOAgent.ps1,Uninstall-AOAgent.ps1} /usr/local/share/ai-observatory/
    echo "Agent ke stažení: $(cat "$here/agent/ao-agent.version")"
fi
install -m 644 "$here/ai-observatory.service" /etc/systemd/system/ai-observatory.service
systemctl daemon-reload
systemctl enable ai-observatory
systemctl restart ai-observatory
sleep 1
systemctl is-active --quiet ai-observatory || { echo "Zkontrolujte journalctl -u ai-observatory." >&2; exit 1; }
if command -v curl >/dev/null; then
    listen=$(grep -m1 '^AO_LISTEN=' "$config" | cut -d= -f2)
    curl -fsS --max-time 5 "http://127.0.0.1:${listen##*:}/health" && echo
fi
echo "Služba ai-observatory běží. Adresu, heslo a token najdete příkazem sudo cat $config."

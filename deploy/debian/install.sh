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
existing=0
if [[ -f "$config" || -f /var/lib/ai-observatory/ao.db ]]; then existing=1; fi
command -v openssl >/dev/null || { echo "Nainstalujte balíček openssl." >&2; exit 1; }

# Never source the administrator's environment file as root.
setting() {
    awk -v key="$1" 'index($0,key "=")==1 {v=substr($0,length(key)+2)} END {print v}' "$config"
}

generate_certificate() (
    umask 077
    local host fqdn san ip tmp
    host=$(hostname)
    fqdn=$(hostname -f 2>/dev/null || true)
    [[ "$host" =~ ^[a-zA-Z0-9._-]+$ ]] || { echo "Neplatné jméno serveru." >&2; exit 1; }
    san="DNS:$host,DNS:localhost,IP:127.0.0.1,IP:::1"
    if [[ "$fqdn" != "$host" && "$fqdn" =~ ^[a-zA-Z0-9._-]+$ ]]; then san+=",DNS:$fqdn"; fi
    for ip in $(hostname -I); do
        if [[ "$ip" =~ ^[0-9a-fA-F.:]+$ ]]; then san+=",IP:$ip"; fi
    done
    tmp=$(mktemp -d "$(dirname "$cert")/tls.XXXXXXXX")
    trap 'rm -f "$tmp/key.pem" "$tmp/cert.pem"; rmdir "$tmp"' EXIT
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -sha256 -nodes -days 3650 \
        -subj "/CN=$host" -addext "subjectAltName=$san" -addext "basicConstraints=critical,CA:FALSE" \
        -addext "extendedKeyUsage=serverAuth" -keyout "$tmp/key.pem" -out "$tmp/cert.pem"
    install -o root -g ai-observatory -m 640 "$tmp/key.pem" "$key"
    install -o root -g ai-observatory -m 640 "$tmp/cert.pem" "$cert"
)

cert=/etc/ai-observatory/server.crt
key=/etc/ai-observatory/server.key
if [[ -f "$config" ]]; then
    configured_cert=$(setting AO_TLS_CERT)
    configured_key=$(setting AO_TLS_KEY)
    if [[ -n "$configured_cert$configured_key" ]]; then
        cert=$configured_cert
        key=$configured_key
    fi
fi
# Prepare a pair for older HTTP installations without changing their ports.
if [[ -z "${configured_cert:-}${configured_key:-}" && ! -e "$cert" && ! -e "$key" ]]; then
    generate_certificate
fi
[[ -s "$cert" && -s "$key" ]] || { echo "Chybí certifikát nebo klíč. Obnovte původní dvojici souborů." >&2; exit 1; }
pin=$(openssl x509 -in "$cert" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
echo "SHA-256 certifikátu pro agenta  --pin $pin"
if [[ ! -f "$config" ]]; then
    token=$(od -An -N 24 -tx1 /dev/urandom | tr -d ' \n')
    password=$(od -An -N 16 -tx1 /dev/urandom | tr -d ' \n')
    (
        umask 077
        cat > "$config" <<CONF
AO_LISTEN=0.0.0.0:$port
AO_TLS_CERT=$cert
AO_TLS_KEY=$key
# AO_LISTEN_HTTP=0.0.0.0:8081
# AO_REQUIRE_STATION_KEY=1
# AO_ALLOW_HTTP_LOGIN=1   # jen vývoj: přihlášení do nástěnky přes HTTP, heslo jde po síti čitelně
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
# AO_DASHBOARD_URL=https://SERVER:$port
CONF
    )
else
    echo "Zachovávám konfiguraci včetně původního portu."
fi

install -m 755 "$here/ao-server" /usr/local/bin/ao-server.new
if (( existing )); then
    # Use the staged binary even on upgrades from versions without backup.
    # Let systemd parse AO_DB exactly as for the service, including quoted paths.
    if ! systemd-run --quiet --wait --pipe --collect --property=User=ai-observatory \
        --property=Group=ai-observatory --property=UMask=0077 --property="EnvironmentFile=$config" \
        /usr/local/bin/ao-server.new backup-before-update; then
        echo "Aktualizace zastavena před výměnou serveru, běží dál původní verze. Důvod je výše." >&2
        rm -f /usr/local/bin/ao-server.new
        exit 1
    fi
fi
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
    listen=$(setting AO_LISTEN)
    address=${listen%:*}
    case "$address" in
        0.0.0.0) address=127.0.0.1 ;;
        '[::]') address='[::1]' ;;
    esac
    if [[ -n "$(setting AO_TLS_CERT)" ]]; then
        # The local certificate may have only a DNS SAN. Authenticate the local
        # probe with its public key even if the bind address is not in the SAN.
        spki=$(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
        curl --noproxy '*' -k --pinnedpubkey "sha256//$spki" -fsS --max-time 5 "https://$address:${listen##*:}/health"
    else
        echo "Dosavadní konfigurace stále používá HTTP. Pro HTTPS nastavte AO_TLS_CERT=$cert a AO_TLS_KEY=$key."
        curl --noproxy '*' -fsS --max-time 5 "http://$address:${listen##*:}/health"
    fi
    echo
fi
echo "Služba ai-observatory běží. Adresu, heslo a token najdete příkazem sudo cat $config."

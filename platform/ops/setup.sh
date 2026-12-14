#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ../deployment/lab/lab-lib.sh
umask 077
[[ $# == 3 || $# == 5 ]] || { echo 'Usage: bash ops/setup.sh SERVER_IP HOST_OR_IP PUBLIC_ANCHOR [CHAIN KEY]'; exit 2; }
private_ipv4 "$1"
if private_ipv4 "$2"; then [[ "$1" == "$2" ]]; else valid_dns "$2"; fi
[[ -f $3 && ! -e state && ! -e .env ]]
docker compose version
mkdir -p state/tls
install -m644 "$3" state/anchor
if [[ $# == 5 ]]; then
 install -m600 "$4" state/tls/front.pem
 install -m600 "$5" state/tls/front.key
 verify=-verify_hostname
 if private_ipv4 "$2"; then verify=-verify_ip; fi
 openssl verify -purpose sslserver "$verify" "$2" -untrusted state/tls/front.pem state/tls/front.pem
else
 (cd state/tls; makecert front "$2")
 openssl x509 -in state/tls/front-ca.pem -noout -fingerprint -sha256
fi
cmp <(openssl x509 -in state/tls/front.pem -pubkey -noout) <(openssl pkey -in state/tls/front.key -pubout)
install -m644 /dev/null state/tls/empty
{
 printf 'BIND_IP=%s\nADMIN_IP=%s\nRETENTION_DAYS=30\n' "$1" "$1"
 for var in DB_ROOT DB_KEY ADMIN_KEY VIEWER_KEY; do printf '%s=%s\n' "$var" "$(openssl rand -hex 32)"; done
} > .env
docker compose config -q
docker compose build receiver
docker compose up -d --pull missing
echo "Check https://$2:9443/ready and https://$2/ from an authorized management station."

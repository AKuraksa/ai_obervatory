#!/bin/bash
set -eu
source "$(dirname "$0")/lab-lib.sh"
cd /opt/observatory-lab
host=$(cat hostname)
date -u
if private_ipv4 "$host"; then
 verify=-verify_ip
 echo "Direct IPv4, expected IP SAN $host"
else
 valid_dns "$host" || exit 2
 verify=-verify_hostname
 getent ahostsv4 "$host" || true
fi
systemctl is-active observatory-lab nginx || true
nginx -t
ss -ltn '( sport = :443 or sport = :9443 )'
openssl x509 -in secrets/front.pem -noout -issuer -dates -fingerprint -sha256 -ext subjectAltName
if [[ $verify == -verify_ip ]]; then
 openssl s_client -connect "$host:443" -noservername -verify_ip "$host" -verify_return_error -CAfile secrets/front-ca.pem -brief </dev/null
fi
if [[ -f secrets/front-ca.pem ]]; then
 openssl verify -purpose sslserver -CAfile secrets/front-ca.pem "$verify" "$host" secrets/front.pem
else
 openssl verify -purpose sslserver -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted secrets/front.pem "$verify" "$host" secrets/front.pem
fi
openssl s_client -connect 127.0.0.1:9443 -noservername -verify_ip 127.0.0.1 -verify_return_error -CAfile secrets/backend-ca.pem -brief </dev/null
systemctl kill -s USR1 --kill-whom=main observatory-lab.service
sleep 1
journalctl -u observatory-lab.service -n 40 --no-pager -o cat | grep '^{"aggregates":' | tail -1

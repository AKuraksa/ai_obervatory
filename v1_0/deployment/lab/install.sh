#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
source /etc/os-release
[[ $EUID == 0 && $ID == debian && $VERSION_ID == 13 && ${1:-} == --disposable-vm ]] || exit 2
source ./lab-lib.sh
parse_lab "${@:2}" || { echo "Expected SERVER_IP CLIENT_IP lab-ca or NAME SERVER_IP CLIENT_IP lab-ca|public [FULLCHAIN KEY]" >&2; exit 2; }
base=/opt/observatory-lab
[[ ! -e $base && ! -L $base && ! -e /etc/nginx && ! -e /etc/systemd/system/observatory-lab.service ]] || { echo "Use a fresh dedicated VM"; exit 1; }
ip -4 -o addr show | grep -Fq " $ip/"
mkdir "$base"
chmod 755 "$base"
echo lab-v1 > "$base/marker"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx nodejs openssl ca-certificates curl dnsutils zip
systemctl stop nginx
[[ -L /etc/nginx/sites-enabled/default ]]
mv /etc/nginx/sites-enabled/default /etc/nginx/sites-available/obs-original-link
install -d -m755 "$base/public" "$base/runtime/sensor"
install -d -m700 "$base/secrets"
install -m644 runtime/audit.cjs "$base/runtime/"
install -m644 runtime/sensor/contract.js "$base/runtime/sensor/"
install -m644 receiver.cjs "$base/"
install -m644 fixture.html fixture.js "$base/public/"
echo 'observatory-lab' > "$base/public/health"
install -m644 /dev/null "$base/public/empty"
printf '%s\n' "$host" > "$base/hostname"
sed -e "s/@HOST@/$host/g" -e "s/@IP@/$ip/g" -e "s/@CLIENT@/$client/g" nginx.conf >/etc/nginx/conf.d/observatory-lab.conf
install -m644 observatory-lab.service /etc/systemd/system/
systemctl daemon-reload
umask 077
cd "$base/secrets"
makecert backend localhost
case "$mode" in
 lab-ca) makecert front "$host"; openssl x509 -in front-ca.pem -noout -fingerprint -sha256 ;;
 public)
   install -m600 "$6" front.pem
   install -m600 "$7" front.key
   openssl x509 -in front.pem -noout -checkhost "$host" | grep -F 'does match'
   openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted front.pem -verify_hostname "$host" front.pem
   ;;
 *) echo "Choose public FULLCHAIN KEY or lab-ca"; exit 1;;
esac
nginx -t
echo "Prepared. Activate only after provisioning."

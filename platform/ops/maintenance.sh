#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
host=$(cat state/host);ip=$(cat state/ip)
case "${1:-}" in
 diagnose)
 docker compose exec -T database sh -ec 'PGPASSWORD="$APP_PASSWORD" psql -h 127.0.0.1 -U obs -d observatory -Atc "select 1"' | grep -qx 1
 [[ $(docker compose exec -T database psql -U obs -d observatory -Atc 'select max(version) from migrations') == 2 ]]
 echo 'database=ready schema=2'
 if [[ -f state/last-backup-check ]];then printf 'last_dump_check=';cat state/last-backup-check;else echo 'last_dump_check=unknown';fi
 args=(--silent --fail --max-time 6 --noproxy '*' --cacert state/public/root.pem)
 if [[ -d state/pki ]];then
  tmp=$(mktemp -d)
  trap 'rm -f "$tmp/crl" "$tmp/crl.pem"; rmdir "$tmp"' EXIT
  curl -fs --max-time 5 --noproxy '*' "http://$ip:9080/issuer.crl" > "$tmp/crl"
  openssl crl -in "$tmp/crl" -inform DER -CAfile state/public/root.pem -verify -out "$tmp/crl.pem"
  args+=(--crlfile "$tmp/crl.pem")
  echo crl=verified
  openssl crl -in "$tmp/crl.pem" -noout -nextupdate
  for role in tls registration;do openssl x509 -in "state/$role/front.pem" -noout -enddate;done
 fi
 for endpoint in 9444/health 9443/ready 443/;do
  port=${endpoint%/*}
  if [[ $port == 443 && -e state/tls/admin-mtls.conf ]];then
   [[ $(curl -s --noproxy '*' --cacert state/public/root.pem --resolve "$host:443:$ip" -o /dev/null -w '%{http_code}' "https://$host/") == 400 ]]
   echo 'console_mtls=client_required';continue
  fi
  curl "${args[@]}" --resolve "$host:$port:$ip" -o /dev/null "https://$host:$endpoint"
  echo "listener_$port=verified"
 done;;
 renew)
 bash ops/pki.sh renew "$host"
 docker compose exec -T gateway nginx -t
 docker compose exec -T gateway nginx -s reload
 docker compose restart issuer;;
 backup) exec bash ops/backup.sh "$2";;
 restore) exec bash ops/restore.sh --empty-isolated-target "$2";;
 upgrade)
 [[ ${3:-} == --confirm-upgrade ]] || exit 2
 bash ops/backup.sh "$2"
 docker tag observatory-local:0.2 observatory-local:rollback
 docker compose build receiver
 docker compose up -d --force-recreate --no-build
 bash ops/maintenance.sh diagnose;;
 rollback)
 [[ ${2:-} == --confirm-rollback ]] || exit 2
 docker tag observatory-local:rollback observatory-local:0.2
 docker compose up -d --force-recreate --no-build;;
 rotate)
 if [[ -f state/accounts/list ]];then exec bash ops/account.sh "${2:?operator alias}" "${3:?role}";fi
 sed -i -e "s/^ADMIN_KEY=.*/ADMIN_KEY=$(openssl rand -hex 32)/" -e "s/^VIEWER_KEY=.*/VIEWER_KEY=$(openssl rand -hex 32)/" .env
 docker compose up -d --no-build --force-recreate receiver gateway;;
 uninstall)
 [[ -e state/installed && ${2:-} == --keep-data ]]
 if [[ -d state/pki ]];then
  grep -Fx "WorkingDirectory=$PWD" /etc/systemd/system/observatory-renew.service >/dev/null
  systemctl disable --now observatory-renew.timer
  rm /etc/systemd/system/observatory-renew.{timer,service}
  systemctl daemon-reload
 fi
 docker compose down
 echo 'Database, keys and state retained.';;
 *) exit 2;;
esac

#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/platform"
source ../deployment/lab/lab-lib.sh
umask 077
fail(){ echo "Stopped: $*" >&2; exit 1; }
repair=0;check=0; auto=0; offline=0; ip=''; host=''; certs=''
while (($#));do
 case "$1" in
 --repair) repair=1;;
 --check) check=1;;
 --non-interactive) auto=1;;
 --offline) offline=1;;
 --config)
 shift
 while IFS='=' read -r k v || [[ -n $k ]];do
 case "$k" in ip) ip=$v;;host) host=$v;;certs) certs=$v;;''|'#'*) ;;*) fail "Unknown configuration field";;esac
 done < "$1";;
 *) fail 'Use --check, --non-interactive, --offline or --config FILE';;
 esac;shift
done
source /etc/os-release
case "$ID:$VERSION_ID" in debian:13|debian:12|ubuntu:24.04) ;;*) fail 'Expected Debian 12/13 or Ubuntu 24.04 test guest';;esac
[[ $(uname -m) == x86_64 ]] || fail 'Expected x86_64'
(( $(awk '/MemTotal/{print $2}' /proc/meminfo) >= 1800000 )) || fail 'Need 2 GB RAM'
(( $(df -Pk .|awk 'END{print $4}') >= 6000000 )) || fail 'Need 6 GB free'
if [[ -f state/installed && $repair == 0 ]];then
 [[ -z $ip || $ip == "$(cat state/ip)" ]] || fail 'Existing deployment address differs'
 if ((check));then echo 'Already installed';exit;fi
 exec bash ops/maintenance.sh diagnose
fi
resume=0
if [[ -f state/phase22 ]];then
 resume=1
 [[ $(cat state/phase22) == "$PWD" ]] || fail 'Installation directory changed'
 ip=${ip:-$(cat state/ip)}
 host=${host:-$(cat state/host)}
 [[ $ip == "$(cat state/ip)" && $host == "$(cat state/host)" && $certs == "$(cat state/certs)" ]] || fail 'Resume with original configuration'
else
 [[ ! -e state && ! -e .env && ! -e /etc/systemd/system/observatory-renew.timer && ! -e /etc/systemd/system/observatory-renew.service ]] || fail 'Foreign installation. Refusing adoption.'
fi
if ! command -v ip >/dev/null || ! command -v ss >/dev/null;then
 (( !check && !offline && EUID==0 )) || fail 'iproute2 required'
 apt-get update && apt-get install -y --no-install-recommends iproute2
fi
if [[ -z $ip ]];then
 mapfile -t choices < <(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | while read -r addr;do if private_ipv4 "$addr";then echo "$addr";fi;done)
 echo "Guest addresses for TLS and listeners (use isolated NIC only): ${choices[*]:-none}"
 if (( ${#choices[@]} == 1 ));then ip=${choices[0]};fi
fi
if [[ -z $ip && $auto == 0 && $check == 0 ]];then read -rp 'Private IPv4 of disposable guest: ' ip;fi
host=${host:-$ip}
if [[ -n $ip ]];then
 private_ipv4 "$ip" || fail 'Invalid private IPv4'
 [[ $host == "$ip" ]] || valid_dns "$host" || fail 'Invalid TLS identity'
 ip -4 -o addr show | grep -F " $ip/" >/dev/null || fail 'Address not assigned'
elif (( !check ));then fail 'Set ip in configuration';fi
command -v ss >/dev/null || fail 'Install iproute2 for preflight'
if (( !resume ));then
[[ -z $(ss -H -ltn '( sport = :443 or sport = :9443 or sport = :9444 or sport = :9080 )') ]] || fail 'Port collision on 443, 9443, 9444 or 9080'
if command -v docker >/dev/null && docker info >/dev/null 2>&1;then
 [[ -z $(docker ps -aq --filter label=com.docker.compose.project=observatory) && -z $(docker volume ls -q --filter name=observatory_pgdata) ]] || fail 'Compose project or database already exists'
fi
fi
missing=()
for cmd in curl openssl ca-certificates;do dpkg-query -W -f='${Status}' "$cmd" 2>/dev/null | grep -q "install ok installed" || missing+=("$cmd");done
command -v dockerd >/dev/null || missing+=(docker.io)
if [[ $ID:$VERSION_ID == debian:13 ]] && ! command -v docker >/dev/null;then missing+=(docker-cli);fi
if ! docker compose version >/dev/null 2>&1;then
 if [[ $ID == ubuntu ]];then missing+=(docker-compose-v2);else missing+=(docker-compose);fi
fi
echo "Missing packages: ${missing[*]:-none}"
if ((check));then echo 'Read-only preflight finished. Supply ip to check binding.';exit;fi
[[ $EUID == 0 ]] || fail 'Run as root'
if ((${#missing[@]}));then
 (( !offline )) || fail 'Offline prerequisite missing'
 apt-get update
 apt-get install -y --no-remove --no-install-recommends "${missing[@]}"
fi
for cmd in curl openssl docker dockerd flock;do command -v "$cmd" >/dev/null || fail "Missing executable $cmd";done
docker --version || fail 'Docker CLI failed'
docker compose version >/dev/null || fail 'Compose v2 required. Supply a reviewed plugin on this distribution.'
systemctl start docker || fail "Docker daemon startup failed"
docker info >/dev/null || fail "Docker daemon unavailable"
exec 9>.install-lock
flock -n 9 || fail "Installation already active"
if (( !resume ));then
[[ -z $(docker images -q observatory-local:0.2) ]] || fail 'Existing local image. Review before changing it.'
[[ -z $(docker ps -aq --filter label=com.docker.compose.project=observatory) && -z $(docker volume ls -q --filter name=observatory_pgdata) ]] || fail 'Existing project'
mkdir state
echo "$ip" > state/ip;echo "$host" > state/host;echo "$certs" > state/certs
echo "$PWD" > state/phase22
fi
stage(){ echo "Stage $1";echo "$1" > state/stage;
 if [[ ${OBS_TEST_PAUSE_BEFORE:-} == "$1" ]];then fail 'Requested lab interruption';fi; }
stage image
chmod 755 ops/init.sh
chmod 644 ops/nginx.conf
[[ $PWD =~ ^/[a-zA-Z0-9._/-]+$ ]] || fail 'Use a trusted installation directory without spaces'
if [[ ! -f state/image ]];then
if ((offline));then
 [[ -n ${IMAGE_SHA256:-} && $(sha256sum images.tar | cut -d' ' -f1) == "$IMAGE_SHA256" ]] || fail 'Trusted IMAGE_SHA256 required'
 docker load -i images.tar
else
 docker build -f Dockerfile -t observatory-local:0.2 ..
fi
docker image inspect -f '{{.Id}}' observatory-local:0.2 > state/image.tmp
mv state/image.tmp state/image
fi
[[ $(docker image inspect -f '{{.Id}}' observatory-local:0.2) == "$(cat state/image)" ]] || fail 'Image mismatch'
stage trust
mkdir -p state/{ledger,public,tls,registration,catalog}
chmod 755 state/{public,registration,catalog}
chown 1000:1000 state/ledger
echo "$ip" > state/ip;echo "$host" > state/host
if [[ ! -f state/trust ]];then
if [[ -z $certs ]];then
 if [[ -d state/pki ]];then mv state/pki "$(mktemp -d state/incomplete.XXXXXX)/pki";fi
 bash ops/pki.sh init "$host"
else
 [[ $certs == /* ]] || fail 'Absolute PKI path required'
 verify=-verify_hostname; if private_ipv4 "$host";then verify=-verify_ip;fi
 for r in tls registration;do
  [[ $(stat -c %a "$certs/$r.key") == 600 ]] || fail 'Expected mode 0600'
  openssl verify -purpose sslserver "$verify" "$host" -CAfile "$certs/root.pem" -untrusted "$certs/$r.pem" "$certs/$r.pem"
  openssl x509 -in "$certs/$r.pem" -checkend 604800 -noout
  cmp <(openssl x509 -in "$certs/$r.pem" -pubkey -noout) <(openssl pkey -in "$certs/$r.key" -pubout)
  install -m600 "$certs/$r.key" state/$r/front.key;install -m644 "$certs/$r.pem" state/$r/front.pem
 done
 ! cmp -s state/tls/front.key state/registration/front.key || fail 'Separate keys required'
 chown 1000:1000 state/registration/front.key
 install -m644 "$certs/root.pem" state/public/root.pem
fi
install -m644 /dev/null state/tls/empty
if [[ -n ${ADMIN_CLIENT_CA:-} ]];then
 openssl x509 -in "$ADMIN_CLIENT_CA" -checkend 604800 -noout
 install -m644 "$ADMIN_CLIENT_CA" state/tls/admin-ca.pem
 echo 'ssl_client_certificate /etc/obs/admin-ca.pem; ssl_verify_client on;' > state/tls/admin-mtls.conf
fi
touch state/trust
fi
stage enrollment
if [[ ! -f state/ledger/authority/anchor ]];then
if [[ -d state/ledger/authority ]];then mv state/ledger/authority "$(mktemp -d state/incomplete.XXXXXX)/authority";fi
docker run --rm --network none --user 1000:1000 -v "$PWD/state/ledger:/ledger" observatory-local:0.2 node issuer.cjs init /ledger/authority
fi
install -m644 state/ledger/authority/anchor state/anchor
install -m644 state/anchor state/catalog/anchor
install -m644 state/public/root.pem state/catalog/root.pem
(cd state/catalog && sha256sum anchor root.pem > approved && chmod 644 approved)
stage configuration
if [[ ! -e .env ]];then
{
 echo "BIND_IP=$ip";echo "ADMIN_IP=$ip";echo 'COMPOSE_FILE=compose.yaml:ops/registration.yaml'
 echo RETENTION_DAYS=30
 for k in DB_ROOT DB_KEY ADMIN_KEY VIEWER_KEY;do echo "$k=$(openssl rand -hex 32)";done
} > .env.tmp
mv .env.tmp .env
fi
[[ -s state/accounts/list ]] || bash ops/account.sh bootstrap admin
if [[ -d state/pki ]];then
 printf '[Unit]\nDescription=Observatory lab certificate maintenance\n[Service]\nType=oneshot\nWorkingDirectory=%s\nExecStart=/bin/bash ops/maintenance.sh renew\n' "$PWD" > /etc/systemd/system/observatory-renew.service
 printf '[Unit]\nDescription=Observatory daily CRL\n[Timer]\nOnCalendar=daily\nPersistent=true\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/observatory-renew.timer
 systemctl daemon-reload; systemctl enable --now observatory-renew.timer
fi
stage startup
if ((repair));then
 docker compose up -d --no-build database
 for i in {1..30};do
  if docker compose exec -T database pg_isready -h 127.0.0.1 -U postgres -q;then break;fi
  sleep 2
 done
 docker compose exec -T --user postgres database bash /docker-entrypoint-initdb.d/create.sh
fi
docker compose up -d --no-build --pull "$([[ $offline == 1 ]] && echo never || echo missing)"
stage readiness
for i in {1..40};do
 if bash ops/maintenance.sh diagnose > state/report.txt;then
  touch state/installed;stage installed
  cat state/report.txt
  docker compose ps --services --filter status=running
  echo "Dashboard https://$host/ | Audit https://$host:9443/events | Registration https://$host:9444/enroll"
  echo "Deployment Center available (local catalog). Initial credential platform/state/credentials/bootstrap"
  echo "From platform run bash ops/maintenance.sh diagnose or bash ops/maintenance.sh uninstall --keep-data"
  exit 0
 fi
 sleep 3
done
fail 'Health check failed. Preserve state and inspect services.'

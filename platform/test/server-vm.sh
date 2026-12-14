#!/bin/bash
set -euo pipefail
[[ ${1:-} == --disposable-vm && -f $2 && ! -e platform/state && ! -e platform/.env ]]
cfg=$(realpath "$2")
bash install.sh --check --config "$cfg"
bash install.sh --non-interactive --config "$cfg"
before=$(sha256sum platform/state/anchor)
bash install.sh --non-interactive --config "$cfg"
[[ $(sha256sum platform/state/anchor) == "$before" ]]
cd platform
docker compose exec -T database psql -U obs -d observatory -Atc 'select version()'
docker compose restart receiver issuer gateway
sleep 12
bash ops/maintenance.sh diagnose
bash ops/maintenance.sh backup "$PWD/state/initial.dump"
docker compose exec -T database createdb -U postgres -O obs restore_check
docker compose exec -T database pg_restore --exit-on-error --no-owner -U obs -d restore_check < state/initial.dump
docker compose exec -T database psql -U obs -d restore_check -Atc 'select max(version) from migrations' | grep -qx 2
docker compose stop receiver
if bash ops/maintenance.sh diagnose;then exit 1;fi
docker compose start receiver
docker compose restart gateway
sleep 10
bash ops/maintenance.sh diagnose
echo 'PASS isolated server lifecycle. Restore validation DB retained until snapshot reset.'

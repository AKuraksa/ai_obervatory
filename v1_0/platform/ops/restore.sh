#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ ${1:-} == --empty-isolated-target && -s $2 ]]
docker compose up -d --wait database
docker compose stop gateway console receiver
[[ $(docker compose exec -T database psql -U obs -d observatory -Atc "select count(*) from pg_tables where schemaname='public'") == 0 ]]
docker compose exec -T database pg_restore --exit-on-error --single-transaction --no-owner -U obs -d observatory < "$2"
echo 'Keep offline until revocations since backup are reconciled.'

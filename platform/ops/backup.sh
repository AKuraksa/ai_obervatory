#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
[[ $# == 1 && $1 == /* && ! -e $1 ]]
set -C
docker compose exec -T database pg_dump -U obs -Fc observatory > "$1"
docker compose exec -T database pg_restore -l < "$1" >/dev/null
date -u +%FT%TZ >| state/last-backup-check

#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../platform"
[[ $EUID == 0 && -f state/lab22 ]]
bash ops/maintenance.sh diagnose
docker compose exec -T receiver node -e '
 const fs=require("node:fs");
 if(!process.getuid()||fs.statSync("issuer.cjs").uid!==0)process.exit(1);
 fs.accessSync("issuer.cjs",fs.constants.R_OK);
 for(const p of [".env","state","images.tar","dist/AIObservatory-x64.msi","app/secrets.key","ops/client.ticket"]){
  if(fs.existsSync(p))process.exit(1)
 }'
(cd state/catalog && sha256sum --strict -c approved)
if [[ ${1:-} == --restore-test ]];then
 umask 077
 tmp=$(mktemp -d)
 db(){ docker compose exec -T database "$@"; }
 testdb=restore_$(openssl rand -hex 8)
 db createdb -U postgres -O obs "$testdb"
 cleanup(){ db dropdb -U postgres "$testdb";rm -f "$tmp/data";rmdir "$tmp"; }
 trap cleanup EXIT
 bash ops/backup.sh "$tmp/data"
 db pg_restore --exit-on-error --single-transaction --no-owner -U obs -d "$testdb" < "$tmp/data"
 for table in sensors daily operations receipts migrations;do
  checksum(){ db psql -v ON_ERROR_STOP=1 -U obs -At -d "$1" -c "select row_to_json(t)::text from $table t order by 1" | sha256sum; }
  original=$(checksum observatory)
  restored=$(checksum "$testdb")
  [[ $original == "$restored" ]]
 done
 echo 'Restored rows match all five tables.'
fi

#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
case ${1:-} in
 server)
 bash deployment/lab/accept-server.sh
 for file in infrastructure-0.2.5.tar.gz Fleet.ps1 lab-tests.zip unix-0.2.5.tar.gz browser-0.2.5.zip AIObservatory-x64.msi; do
  [[ -s platform/state/catalog/$file ]]
 done
 cd platform
 docker compose exec -T database psql -U obs -d observatory -v ON_ERROR_STOP=1 -c 'SELECT module,kind,source,confidence,sum(n) FROM daily WHERE cardinality(contributors)>=5 GROUP BY 1,2,3,4'
 docker compose exec -T receiver node -e 'if(process.env.SUPPRESS_SMALL!=="1")process.exit(1)' ;;
 enrollment) bash deployment/lab/verify-client.sh;;
 backup) bash deployment/lab/accept-server.sh --restore-test;;
 linux) systemctl start observatory23.service
 systemctl is-active observatory23.timer
 test -s /var/lib/observatory23/grant
 test -s /var/lib/observatory23/queue
 systemctl show observatory23.service -p Result -p User;;
 fixtures) cd platform; node --test test/modules.test.cjs test/hardening.test.cjs test/privacy.test.cjs;;
 postgres) : "${EMPTY_TEST_DATABASE_URL:?An isolated empty benchmark database is required}"
 [[ ${2:-} == --empty-disposable-target ]]
 cd platform
 node -e 'const p=new(require("pg").Client)({connectionString:process.env.EMPTY_TEST_DATABASE_URL});(async()=>{await p.connect();const r=await p.query("select count(*)::int as n from pg_tables where schemaname=current_schema()");if(r.rows[0].n)process.exitCode=1;await p.end()})()'
 node test/load.cjs;;
 *) echo 'Choose server, enrollment, backup, linux, fixtures or postgres';exit 2;;
esac

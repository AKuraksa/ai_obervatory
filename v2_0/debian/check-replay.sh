#!/bin/bash
# Optional Debian test. An isolated, owner-only temporary Unix socket, never a system cluster.
set -euo pipefail
[[ "$(uname -s)" == Linux && "$(id -u)" != 0 ]] || exit 1
cd "$(dirname "$0")/.."
umask 077
export PATH=/usr/lib/postgresql/17/bin:/usr/bin:/bin
unset PGSERVICE PGSERVICEFILE PGHOST PGHOSTADDR PGPORT PGDATABASE PGUSER PGPASSWORD PGOPTIONS
dir=$(mktemp -d /tmp/ao-replay.XXXXXXXX)
cleanup(){
 if [[ -f "$dir/db/postmaster.pid" ]]; then pg_ctl -D "$dir/db" -m fast -w stop || return; fi
 [[ ! -f "$dir/db/postmaster.pid" ]] && rm -rf -- "$dir"
}
trap cleanup EXIT
initdb -D "$dir/db" -U migrator --auth-local=trust --auth-host=reject --locale=C --encoding=UTF8 >/dev/null
pg_ctl -D "$dir/db" -l "$dir/log" -w -o "-h '' -k $dir -p 55405" start
psql -X -v ON_ERROR_STOP=1 -h "$dir" -p 55405 -U migrator -d postgres <<'SQL'
BEGIN;
\i migrations/001.sql
\i migrations/004.sql
INSERT INTO vault.member(kid,scope,mask,start_day,end_day) VALUES(repeat('k',43),2,168960,20000,20364);
SET LOCAL ROLE publisher;
SELECT vault.advance(20000,ARRAY[20000],ARRAY[decode(repeat('01',32),'hex')]);
SET LOCAL ROLE verifier;
DO $$
DECLARE result text; expected text;
BEGIN
 FOREACH expected IN ARRAY ARRAY['applied','replayed'] LOOP
  SELECT vault.apply(repeat('k',43),2,168960::bigint,20000,1::bigint,decode(repeat('02',32),'hex'),
    ARRAY[11,10,0,0,0,1,13,11,0,0,0,1],
    ARRAY[decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex')],decode(repeat('01',32),'hex')) INTO result;
  IF result IS DISTINCT FROM expected THEN RAISE EXCEPTION 'bad replay result'; END IF;
 END LOOP;
END $$;
RESET ROLE;
DO $$ BEGIN
 IF (SELECT count(*) FROM vault.staging)<>2 OR (SELECT sum(total) FROM vault.staging)<>2
 OR has_table_privilege('reader','vault.staging','SELECT') OR has_schema_privilege('reader','inventory','USAGE')
 THEN RAISE EXCEPTION 'invalid total or privileges'; END IF;
END $$;
SET LOCAL ROLE publisher;
SELECT vault.advance(20009,ARRAY[20000],ARRAY[decode(repeat('01',32),'hex')]);
SET LOCAL ROLE reader;
DO $$ BEGIN
 IF EXISTS(SELECT FROM reports.closed) THEN RAISE EXCEPTION 'one witness released'; END IF;
END $$;
ROLLBACK;
SQL
echo "Replay did not increase totals. Reader isolation and single-key suppression OK."

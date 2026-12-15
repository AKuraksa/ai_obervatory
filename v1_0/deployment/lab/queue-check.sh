#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../platform"
[[ $EUID == 0 && -f state/lab22 && ${1:-} == --synthetic-only && $2 == /* && -f $2 && ! -L $2 ]]
[[ $(stat -c %s "$2") -le 16640 ]]
mapfile -t hashes < "$2"
(( ${#hashes[@]} > 0 && ${#hashes[@]} <= 256 ))
for value in "${hashes[@]}";do [[ $value =~ ^[0-9a-f]{64}$ ]];done
digest=$(cat state/client-digest)
[[ $digest =~ ^[0-9a-f]{64}$ ]]
handle=$(cat "state/ledger/authority/$digest.used")
[[ $handle =~ ^[0-9a-f]{64}$ ]]
# Private test input on stdin. Require one receipt per captured UUID and aggregate conservation.
result=$({
 echo 'CREATE TEMP TABLE pending(hash text primary key);'
 echo 'COPY pending FROM STDIN;'
 printf '%s\n' "${hashes[@]}"
 echo '\.'
 echo "SELECT count(*) FROM receipts JOIN pending ON encode(sha256(convert_to(uuid::text,'UTF8')),'hex')=hash WHERE handle='$handle';"
 echo "SELECT count(*)=coalesce((select sum(n) from daily),0) FROM receipts;"
} | docker compose exec -T database psql -X -qAt -v ON_ERROR_STOP=1 -U obs -d observatory)
[[ $result == "${#hashes[@]}"$'\nt' ]]
echo "PASS all ${#hashes[@]} synthetic receipts present and aggregate totals reconciled"

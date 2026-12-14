#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../platform"
[[ -f state/lab22 ]]
digest=$(cat state/client-digest)
[[ $digest =~ ^[0-9a-f]{64}$ ]]
if [[ ${1:-} == --wait ]];then
 for i in {1..360};do
  if bash "$PWD/../deployment/lab/verify-client.sh" >/dev/null 2>&1;then
   echo enrolled > state/enrollment-result
   exit 0
  fi
  sleep 10
 done
 echo timeout > state/enrollment-result
 exit 1
fi
handle=$(cat "state/ledger/authority/$digest.used")
[[ $handle =~ ^[0-9a-f]{64}$ ]]
status=$(docker compose exec -T database psql -U obs -d observatory -Atc "select case when revoked then 'revoked' when last_day is not null then 'enrolled' end from sensors where handle='$handle' and module='windows'")
echo "Independent enrollment status: ${status:-missing}"
[[ $status == enrolled ]]

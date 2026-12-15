#!/bin/bash
# New protected, individual bootstrap. Never place these files in the catalog.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../platform"
[[ $EUID == 0 && -f state/lab22 && $# == 2 && $1 =~ ^(endpoint|local|fleet|profile|linux|network|darwin)$ && $2 =~ ^[a-z0-9-]{1,24}$ ]]
dir=state/slot-$2
mkdir "$dir"
docker compose exec -T issuer node issuer.cjs issue /ledger/authority "$1" "/ledger/$2.ticket"
install -m600 "state/ledger/$2.ticket" "$dir/ticket"
install -m600 state/public/root.pem state/anchor state/pki/current.pem "$dir/"
rm -- "state/ledger/$2.ticket"
echo 'Transfer only the new slot privately. One installation, one hour.'

#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
[[ $1 =~ ^[a-z0-9_-]{1,32}$ && $2 =~ ^(viewer|admin|disable)$ ]]
mkdir -p state/{accounts,credentials}
chmod 755 state/accounts
exec 8>state/.account-lock
flock -x 8
touch state/accounts/list
awk -v id="$1" '$1!=id' state/accounts/list > state/accounts/new
if [[ $2 != disable ]];then
 key=$(openssl rand -hex 32)
 printf '%s %s %s\n' "$1" "$2" "$(printf %s "$key"|sha256sum|cut -d' ' -f1)" >> state/accounts/new
 printf '%s\n' "$key" > "state/credentials/$1"
 echo "Collect state/credentials/$1 privately and remove the plaintext copy."
fi
grep -q ' admin ' state/accounts/new || { echo 'Cannot remove last administrator';exit 1; }
chmod 644 state/accounts/new
mv state/accounts/{new,list}

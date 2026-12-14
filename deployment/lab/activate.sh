#!/bin/bash
set -euo pipefail
base=/opt/observatory-lab
[[ $EUID == 0 && $(cat "$base/marker") == lab-v1 ]]
for f in trust.json inventory.json; do
 [[ -f $1/$f && ! -L $1/$f ]]
 install -m600 "$1/$f" "$base/secrets/$f.new"
done
cd "$base"
node -e "const fs=require('fs');const keys=require('./runtime/audit.cjs').loadInventory(JSON.parse(fs.readFileSync('secrets/trust.json.new')),fs.readFileSync('secrets/inventory.json.new','utf8'));console.log('Verified keys',keys.size)"
for f in trust.json inventory.json; do mv "secrets/$f.new" "secrets/$f"; done
nginx -t
systemctl restart observatory-lab
for i in {1..10}; do
 if [[ $(curl -s --max-time 3 --noproxy '*' --cacert secrets/backend-ca.pem -o /dev/null -w '%{http_code}' https://127.0.0.1:9443/events) == 400 ]]; then
   systemctl restart nginx
   echo 'Backend TLS verified. Check /health from Windows.'
   exit 0
 fi
 sleep 1
done
echo 'Backend not ready' >&2
exit 1

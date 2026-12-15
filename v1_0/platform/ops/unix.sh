#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
[[ $EUID == 0 && $(uname) == Linux ]]
app=/opt/observatory23
cfg=/etc/observatory23
state=/var/lib/observatory23
unit=/etc/systemd/system/observatory23
case ${1:-} in
 prerequisites)
 [[ ${2:-} == --approve-debian-packages ]]
 apt-get update
 apt-get install -y --no-install-recommends nodejs openssl ca-certificates python3;;
 refresh-crl)
 [[ -f $cfg/owned && $2 == /* ]]
 openssl crl -in "$2" -verify -CAfile "$cfg/root.pem" -noout
 expiry=$(openssl crl -in "$2" -noout -nextupdate)
 (( $(date -d "${expiry#nextUpdate=}" +%s) > $(date +%s) ))
 install -m640 -g observatory23 "$2" "$cfg/current.new"
 mv "$cfg/current.new" "$cfg/current.pem";;
 upgrade)
 [[ -f $cfg/owned && ${2:-} == --verified-release ]]
 systemctl stop observatory23.timer observatory23.service
 install -m644 platform/{unix.cjs,channels.cjs,protocol.cjs,registry.cjs,contract23.js} "$app/platform/"
 install -m644 sensor/contract.js "$app/sensor/"
 install -m644 deployment/lab/endpoint.cjs "$app/deployment/lab/"
 systemctl start observatory23.timer;;
 install)
 [[ $# == 5 && $2 =~ ^(linux|network)$ && $3 =~ ^[a-z0-9.-]+$ && $4 == /* && $5 =~ ^(10|1800)$ ]]
 [[ ! -e $app && ! -e $cfg && ! -e $state && ! -e $unit.timer && ! -e $unit.service ]]
 if getent passwd observatory23 || getent group observatory23;then exit 1;fi
 /usr/bin/node -e 'if(+process.versions.node.split(".")[0]<20)process.exit(1);require("./deployment/lab/endpoint.cjs")(process.argv[1])' "$3"
 anchor=$(cat "$4/anchor")
 [[ $anchor =~ ^[A-Za-z0-9+/]{122}==$ && $(cat "$4/ticket") =~ ^[0-9a-f]{64}$ ]]
 openssl crl -in "$4/current.pem" -verify -CAfile "$4/root.pem" -noout
 useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin observatory23
 install -d -m755 "$app"/{platform,sensor,deployment/lab}
 install -m644 platform/{unix.cjs,channels.cjs,protocol.cjs,registry.cjs,contract23.js} "$app/platform/"
 install -m644 sensor/contract.js "$app/sensor/"
 install -m644 deployment/lab/endpoint.cjs "$app/deployment/lab/"
 install -d -m750 -g observatory23 "$cfg"
 install -d -m700 -o observatory23 "$state"
 install -m640 -g observatory23 "$4"/{ticket,root.pem,current.pem} "$cfg/"
 if [[ $2 == network ]];then install -m640 -g observatory23 /dev/null "$cfg/domains";fi
 printf '{"enabled":true,"scope":"%s","host":"%s","anchor":"%s"}\n' "$2" "$3" "$anchor" > "$cfg/policy"
 chgrp observatory23 "$cfg/policy"; chmod 640 "$cfg/policy"
 cat > "$unit.service" <<EOF
[Unit]
Description=AI Observatory visible metadata sample
After=network-online.target
[Service]
Type=oneshot
User=observatory23
WorkingDirectory=$state
ExecStart=/usr/bin/node $app/platform/unix.cjs
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$state
UMask=0077
TimeoutStartSec=300
EOF
 cat > "$unit.timer" <<EOF
[Timer]
OnBootSec=10
OnUnitInactiveSec=${5}s
AccuracySec=1s
[Install]
WantedBy=timers.target
EOF
 chmod 644 "$unit.service" "$unit.timer"
 touch "$cfg/owned"
 systemctl daemon-reload
 systemctl enable --now observatory23.timer
 systemctl start observatory23.service;;
 remove)
 [[ ${2:-} == --retire && -f $cfg/owned && ! -L $state && ! -L $cfg && ! -L $app ]]
 systemctl disable --now observatory23.timer
 systemctl stop observatory23.service
 userdel observatory23
 rm -f "$unit.service" "$unit.timer"
 rm -rf --one-file-system -- "$cfg" "$state" "$app"
 systemctl daemon-reload;;
 *) exit 2;;
esac

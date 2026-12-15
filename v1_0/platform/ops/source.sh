#!/bin/bash
# Install beside an authorized Linux network reporter. Do not grant DB access here.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
base=/opt/observatory24-source
dir=/var/lib/obs-source
unit=/etc/systemd/system/observatory24-source
cfg=/etc/observatory23
[[ $EUID == 0 && -f $cfg/owned ]]
case ${1:-} in
 install)
 [[ ! -e $dir && ! -e $base && ! -e $unit.service && ! -e $unit.timer ]]
 grep -Fq '"scope":"network"' "$cfg/policy"
 [[ $2 =~ ^(pihole|opnsense|wazuh)$ && $3 =~ ^[a-z_][a-z0-9_-]*$ && $(id -u "$3") =~ ^[1-9][0-9]*$ && $3 != observatory23 ]]
 if [[ $2 == pihole ]];then
  runuser -u "$3" -- test -r /etc/pihole/pihole-FTL.db
  /usr/bin/python3 -I -c 'import sqlite3'
 fi
 install -d -m755 "$base"
 install -d -m2750 -o "$3" -g observatory23 "$dir"
 install -m644 indicators.txt pihole.py "$base/"
 echo "$2" > "$base/owned"
 install -m640 -g observatory23 "$base/owned" "$cfg/source"
 if [[ $2 == pihole ]];then
 cat > "$unit.service" <<EOF
[Service]
Type=oneshot
User=$3
ExecStart=/usr/bin/python3 -IB $base/pihole.py
ProtectSystem=strict
ProtectHome=true
PrivateNetwork=true
PrivateTmp=true
NoNewPrivileges=true
ReadWritePaths=$dir
MemoryMax=96M
TimeoutStartSec=10
EOF
 cat > "$unit.timer" <<EOF
[Timer]
OnBootSec=15
OnUnitInactiveSec=60
AccuracySec=5
[Install]
WantedBy=timers.target
EOF
 chmod 644 "$unit.service" "$unit.timer"
 systemctl daemon-reload
 systemctl enable --now observatory24-source.timer
 fi;;
 remove)
 [[ -f $base/owned && ! -L $dir && ${2:-} == --confirm ]]
 if grep -qx pihole "$base/owned";then
 systemctl disable --now observatory24-source.timer
 systemctl stop observatory24-source.service
 rm "$unit.service" "$unit.timer"
 systemctl daemon-reload
 fi
 rm -f "$cfg/source" "$dir/domains" "$base/owned" "$base/pihole.py" "$base/indicators.txt"
 rmdir "$base" "$dir";;
 *) exit 2;;
esac

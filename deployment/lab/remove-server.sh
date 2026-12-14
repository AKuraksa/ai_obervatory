#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../platform"
[[ $EUID == 0 && -f state/lab22 && $(cat state/phase22) == "$PWD" ]]
[[ ${1:-} == --keep-data || ${1:-} == --delete-lab-database-and-keys ]]
if systemctl is-active --quiet observatory-check22.service;then systemctl stop observatory-check22.service;fi
if [[ -f /etc/systemd/system/observatory-renew.service ]];then
 bash ops/maintenance.sh uninstall --keep-data
else
 docker compose down
fi
if [[ $1 == --delete-lab-database-and-keys ]];then
 docker compose down -v
 if [[ $(docker image inspect -f '{{.Id}}' observatory-local:0.2) == "$(cat state/image)" ]];then docker image rm observatory-local:0.2;fi
 [[ ! -L state ]]
 rm -rf --one-file-system -- state
 rm -f -- .env .install-lock
fi

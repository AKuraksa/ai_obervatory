#!/bin/bash
set -euo pipefail
[[ $EUID == 0 && ${1:-} == --disposable-vm && ! -L /opt/observatory-lab && $(cat /opt/observatory-lab/marker) == lab-v1 ]]
systemctl stop observatory-lab.service 2>/dev/null || true
systemctl disable --now nginx.service
rm -f -- /etc/nginx/conf.d/observatory-lab.conf /etc/systemd/system/observatory-lab.service
if [[ -L /etc/nginx/sites-available/obs-original-link && ! -e /etc/nginx/sites-enabled/default ]]; then
 mv /etc/nginx/sites-available/obs-original-link /etc/nginx/sites-enabled/default
fi
systemctl daemon-reload
rm -rf --one-file-system -- /opt/observatory-lab
echo 'Services stopped. Restore clean VM snapshot for packages, journal, transfer folders and operator files.'

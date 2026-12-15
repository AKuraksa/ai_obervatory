#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
[[ $EUID == 0 && $# == 3 && $1 == /* && $2 =~ ^[0-9a-f]{64}$ ]]
release=$1
source deployment/lab/lab-lib.sh
private_ipv4 "$3"
command -v openssl >/dev/null || { apt-get update && apt-get install -y openssl; }
(
 cd "$release"
 [[ $(sha256sum lab-signing.pem | cut -d' ' -f1) == "$2" ]]
 openssl x509 -in lab-signing.pem -checkend 0 -noout
 openssl dgst -sha256 -verify <(openssl x509 -in lab-signing.pem -pubkey -noout) -signature signature.bin SHA256SUMS
 sha256sum --strict -c SHA256SUMS
 grep -q '"version": "0.2.5"' release.json
)
if [[ -d platform/state && ! -f platform/state/lab22 ]];then
 [[ -f platform/state/phase22 && ! -e platform/state/installed ]] || exit 1
fi
printf 'ip=%s\n' "$3" | bash install.sh --non-interactive --config /dev/stdin
cd platform
touch state/lab22
files=(infrastructure-0.2.5.tar.gz Fleet.ps1 Publisher.ps1 lab-tests.zip unix-0.2.5.tar.gz browser-0.2.5.zip AIObservatory-x64.msi deployment.md policies.zip Diagnose.ps1 Provision.ps1 lab-client.ps1 remove-client.ps1 release.json sbom.cdx.json lab-signing.pem signature.bin SHA256SUMS Chrome.zip Edge.zip Firefox.zip Brave.zip)
for f in "${files[@]}";do
 case "$f" in lab-signing.pem|signature.bin|SHA256SUMS) ;; *)
  grep -Fx "$(cd "$release" && sha256sum "$f")" "$release/SHA256SUMS" >/dev/null;;
 esac
 install -m644 "$release/$f" "state/catalog/$f"
done
(cd state/catalog && sha256sum anchor root.pem "${files[@]}" > approved.tmp && chmod 644 approved.tmp && mv approved.tmp approved)
if [[ ! -d state/client && ! -s state/client-digest ]];then
 mkdir -p state/client.new
 install -m600 state/public/root.pem state/anchor state/client.new/
 if [[ ! -s state/ledger/client.ticket ]];then
  docker compose exec -T issuer node issuer.cjs issue /ledger/authority endpoint /ledger/client.ticket
 fi
 install -m600 state/ledger/client.ticket state/client.new/client.ticket
 mv state/client.new state/client
fi
if [[ ! -s state/client-digest ]];then
 sha256sum state/client/client.ticket | cut -d' ' -f1 > state/client-digest
fi
if ! systemctl is-active --quiet observatory-check22.service;then
 systemd-run --collect --unit=observatory-check22 /bin/bash "$PWD/../deployment/lab/verify-client.sh" --wait
fi
echo 'Deployment Center catalog published. Transfer platform/state/client once via protected media within one hour.'
echo 'Verify after enrollment with bash deployment/lab/verify-client.sh from the project root.'

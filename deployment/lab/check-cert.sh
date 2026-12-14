#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
source ./lab-lib.sh
parse_lab 10.77.40.10 10.77.40.20 lab-ca
[[ $ip == "$host" ]]
parse_lab audit.test 10.77.40.10 10.77.40.20 lab-ca
parse_lab audit.test 10.77.40.10 10.77.40.20 public fullchain key
for bad in 10.00.0.1 10.1.1.256 172.32.0.1 8.8.8.8 127.0.0.1 10.77.40.20; do
 if parse_lab "$bad" 10.77.40.20 lab-ca; then exit 1; fi
done
if parse_lab 10.77.40.11 10.77.40.10 10.77.40.20 lab-ca; then exit 1; fi
if parse_lab 10.77.40.10 10.77.40.10 10.77.40.20 public chain key; then exit 1; fi
umask 077
tmp=$(mktemp -d)
trap 'cd /; rm -f -- "$tmp"/{front,backend}{-ca,}.{key,pem,srl,csr,ext} "$tmp/openssl.log"; rmdir -- "$tmp"' EXIT
cd "$tmp"
export MSYS2_ARG_CONV_EXCL=/CN=
makecert front 10.77.40.10 2>openssl.log
openssl x509 -in front.pem -noout -ext subjectAltName
if openssl verify -CAfile front-ca.pem -verify_ip 10.77.40.11 front.pem >/dev/null 2>&1; then exit 1; fi
makecert backend localhost 2>>openssl.log
openssl verify -CAfile backend-ca.pem -verify_ip 127.0.0.1 backend.pem
makecert front audit.test 2>>openssl.log
if openssl verify -CAfile front-ca.pem -verify_ip 10.77.40.10 front.pem >/dev/null 2>&1; then exit 1; fi
echo 'PASS address validation, DNS SAN, IP SAN, loopback and mismatch rejection'

#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
source ../deployment/lab/lab-lib.sh
cmd=$1
host=$2
if private_ipv4 "$host"; then san=IP; verify=-verify_ip;else valid_dns "$host" || exit 2;san=DNS;verify=-verify_hostname;fi
mkdir -p state/{pki,tls,registration,public}
cd state/pki
if [[ $cmd == init ]]; then
 [[ ! -e ca.key && ! -e ca.pem ]]
 openssl req -new -x509 -nodes -newkey rsa:3072 -days 365 -subj /CN=Observatory-Lab-Root -keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash
 touch index
 echo 1000 > serial
 echo 1000 > crlnumber
 cat > ca.cnf <<EOF
[ca]
default_ca=lab
[lab]
database=index
serial=serial
crlnumber=crlnumber
new_certs_dir=.
certificate=ca.pem
private_key=ca.key
default_days=30
default_crl_days=7
default_md=sha256
policy=policy
unique_subject=no
crl_extensions=crl
[policy]
commonName=supplied
[crl]
authorityKeyIdentifier=keyid:always
EOF
 echo 'unique_subject = no' > index.attr
 install -m644 ca.pem ../public/root.pem
fi
[[ $(stat -c %a ca.key) == 600 ]]
openssl x509 -in ca.pem -checkend 2678400 -noout
openssl ca -config ca.cnf -gencrl -out current.pem
openssl crl -in current.pem -CAfile ca.pem -verify -noout
openssl crl -in current.pem -outform DER -out ../public/issuer.tmp
chmod 644 ../public/issuer.tmp
mv ../public/issuer.tmp ../public/issuer.crl
for role in tls registration; do
 dest=../$role
 if [[ $cmd == renew ]] && openssl x509 -in "$dest/front.pem" -checkend 604800 -noout;then continue;fi
 openssl req -new -nodes -newkey rsa:2048 -subj "/CN=Observatory-$role" -keyout candidate.key -out candidate.csr
 cat > leaf.ext <<EOF
basicConstraints=critical,CA:FALSE
subjectAltName=$san:$host
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment
crlDistributionPoints=URI:http://$host:9080/issuer.crl
EOF
 openssl ca -batch -notext -config ca.cnf -extfile leaf.ext -in candidate.csr -out candidate.pem
 openssl verify -purpose sslserver -crl_check -CRLfile current.pem -CAfile ca.pem "$verify" "$host" candidate.pem
 install -m600 candidate.key "$dest/front.key"
 install -m644 candidate.pem "$dest/front.pem"
 if [[ $role == registration && $EUID == 0 ]];then chown 1000:1000 "$dest/front.key";fi
done

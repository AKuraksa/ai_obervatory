private_ipv4(){
 local value=$1 octet
 local -a octets
 [[ $value =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) && $value =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
 IFS=. read -ra octets <<< "$value"
 for octet in "${octets[@]}"; do
   [[ $octet =~ ^(0|[1-9][0-9]{0,2})$ ]] && ((10#$octet <= 255)) || return 1
 done
}
valid_dns(){
 [[ ${#1} -le 253 && $1 =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]
}
parse_lab(){
 if [[ $# == 3 && $3 == lab-ca ]]; then
   host=$1; ip=$1; client=$2; mode=lab-ca
 elif [[ $# == 4 && $4 == lab-ca || $# == 6 && $4 == public ]]; then
   host=$1; ip=$2; client=$3; mode=$4
 else
   return 1
 fi
 private_ipv4 "$ip" && private_ipv4 "$client" && [[ $ip != "$client" ]] || return 1
 if private_ipv4 "$host"; then
   [[ $host == "$ip" && $mode == lab-ca ]]
 else
   valid_dns "$host"
 fi
}
makecert(){
 local label=$1 target=$2 san="DNS:$2" verify=-verify_hostname
 if [[ $label == backend ]]; then
   san="DNS:localhost,IP:127.0.0.1"
 elif private_ipv4 "$target"; then
   san="IP:$target"; verify=-verify_ip
 else
   valid_dns "$target" || return 1
 fi
 openssl req -x509 -newkey rsa:3072 -nodes -days 14 -subj "/CN=Disposable-$label-CA" \
   -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
   -keyout "$label-ca.key" -out "$label-ca.pem"
 openssl req -new -newkey rsa:2048 -nodes -keyout "$label.key" -subj "/CN=Disposable-$label" -out "$label.csr"
 printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n' "$san" > "$label.ext"
 openssl x509 -req -in "$label.csr" -CA "$label-ca.pem" -CAkey "$label-ca.key" -CAcreateserial -days 7 -extfile "$label.ext" -out "$label.pem"
 openssl verify -purpose sslserver -CAfile "$label-ca.pem" "$verify" "$target" "$label.pem"
 rm -- "$label-ca.key" "$label.csr" "$label.ext"
}

#!/bin/sh
# Makes the certificates of this directory in the directory $1 (OpenSSL 3, keytool); README.md says what each is.
set -eu
cd "$1"
key() { openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"; }
dates='-not_before 20260101000000Z -not_after 21260101000000Z'
key ca
openssl req -x509 -new -key ca.key -subj '/CN=names ca' $dates -out ca.crt \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
leaf() { # name, subject, subjectAltName or '', the CA if not ours
  key "$1"
  printf 'basicConstraints=CA:FALSE\n' > "$1.ext"
  [ -z "$3" ] || printf 'subjectAltName=%s\n' "$3" >> "$1.ext"
  openssl req -new -key "$1.key" -subj "$2" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "${4:-ca}.crt" -CAkey "${4:-ca}.key" $dates -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  cat "$1.key" "$1.crt" > "$1.pem"
  rm "$1.key" "$1.crt" "$1.csr" "$1.ext"
}
leaf other /O=test/CN=other.example DNS:other.example
leaf cn_localhost /O=test/CN=localhost ''
leaf cn_localhost_other_san /O=test/CN=localhost DNS:other.example
leaf san_localhost /O=test/CN=other.example DNS:first.example,DNS:LocalHost
leaf address /O=test/CN=other.example IP:127.0.0.1
leaf service /O=test/CN=svc ''
leaf two_cns /CN=localhost/O=test/CN=other.example ''
leaf two_cns_other_first /CN=other.example/O=test/CN=localhost ''
leaf no_cn /O=test DNS:other.example
leaf wildcard '/O=test/CN=*.0.0.1' ''
leaf wildcard_within '/O=test/CN=1*7.0.0.1' ''
leaf wildcard_other '/O=test/CN=2*.0.0.1' ''
leaf wildcard_alone '/O=test/CN=*' ''
# trusted itself
key pinned_other
openssl req -x509 -new -key pinned_other.key -subj '/O=test/CN=other.example' $dates -out pinned_other.crt \
  -addext basicConstraints=critical,CA:FALSE -addext subjectAltName=DNS:other.example
# trusted itself, issued by a CA that is not
key stranger
openssl req -x509 -new -key stranger.key -subj '/CN=stranger' $dates -out stranger.crt \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
leaf pinned_issued /O=test/CN=other.example DNS:other.example stranger
openssl x509 -in pinned_issued.pem -out pinned_issued.crt
for name in ca pinned_other pinned_issued; do
  keytool -importcert -noprompt -alias $name -file $name.crt -keystore trust.p12 -storetype PKCS12 -storepass password
done
cat pinned_other.key pinned_other.crt > pinned_other.pem
rm ca.key ca.crt pinned_other.key pinned_other.crt stranger.key stranger.crt pinned_issued.crt

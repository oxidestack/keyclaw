#!/bin/sh
# gives the running Oracle Database container (kc1274-oracledb) four TLS endpoints (see below) and writes the client trust material under $1 (default /tmp/kc1290-tls). Runs on amd64 and arm64 alike, natively.
#   2484 self-signed certificate (CN/SAN oracledb)        2485 certificate signed by the test CA
#   2486 CA-signed, expired 2021-01-01                    2487 CA-signed for the name other.example only
# Needs docker (a daemon the caller may use), openssl; keytool comes from the Keycloak image. Remove with: docker rm -f -v kc1290-tls-{ss,ca,exp,mm}
set -eu
exec 3>&2
OUT=${1:-/tmp/kc1290-tls}
DB=${DB:-kc1274-oracledb}
KC_IMG=${KC_IMG:-quay.io/keycloak/keycloak:26.5.3}
PW=WalletPw1
mkdir -p "$OUT" && cd "$OUT"
cfg() { printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\n' "$1" > "$2.ext"; }
SAN=DNS:oracledb,DNS:localhost,IP:127.0.0.1
openssl req -x509 -newkey rsa:2048 -nodes -keyout rootca.key -out rootca.pem -subj "/CN=kc1290 test CA" -days 3650 \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign,cRLSign
mk() { # name, san, common name
  n=$1; san=$2; cn=${3:-oracledb}
  openssl req -newkey rsa:2048 -nodes -keyout $n.key -out $n.csr -subj "/CN=$cn"
  cfg "$san" $n
}
mk ss "$SAN"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ss.key -out ss.pem -subj "/CN=oracledb" -days 3650 -addext subjectAltName=$SAN
mk ca "$SAN"
openssl x509 -req -in ca.csr -CA rootca.pem -CAkey rootca.key -CAcreateserial -out ca-srv.pem -days 3650 -extfile ca.ext
mk mm DNS:other.example other.example
openssl x509 -req -in mm.csr -CA rootca.pem -CAkey rootca.key -CAcreateserial -out mm-srv.pem -days 3650 -extfile mm.ext
mk exp "$SAN"
# an expired certificate: `openssl ca` takes explicit dates
mkdir -p cadb && : > cadb/index.txt && echo 01 > cadb/serial
cat > ca.cnf <<CNF
[ca]
default_ca=c
[c]
dir=./cadb
database=./cadb/index.txt
new_certs_dir=./cadb
serial=./cadb/serial
default_md=sha256
policy=p
copy_extensions=none
[p]
commonName=supplied
CNF
openssl ca -batch -config ca.cnf -cert rootca.pem -keyfile rootca.key -in exp.csr -out exp-srv.pem \
  -startdate 20200101000000Z -enddate 20210101000000Z -extfile exp.ext
chmod a+r *.key *.pem
# client trust: PKCS12 truststores (password changeit), PEM wallets. keytool runs as the caller, so that the stores are the
# caller's own files and the `chmod` below needs no root.
me=$(id -u):$(id -g)
docker run --rm --user "$me" -v "$OUT":/t --entrypoint keytool "$KC_IMG" -importcert -noprompt -alias ca -file /t/rootca.pem -keystore /t/trust-ca.p12 -storetype PKCS12 -storepass changeit
docker run --rm --user "$me" -v "$OUT":/t --entrypoint keytool "$KC_IMG" -importcert -noprompt -alias ss -file /t/ss.pem -keystore /t/trust-ss.p12 -storetype PKCS12 -storepass changeit
mkdir -p wallet-sso && printf 'not a wallet' > wallet-sso/cwallet.sso
mkdir -p wallet-ca wallet-ss && cp rootca.pem wallet-ca/ewallet.pem && cp ss.pem wallet-ss/ewallet.pem
chmod -R a+rX "$OUT"
# TCPS endpoints: the slim image's Oracle home has no orapki (no wallet tooling), so TLS is terminated by socat in the database
# container's network namespace and forwarded to its plain listener. The Oracle Net protocol runs inside the TLS tunnel
# exactly as on a TCPS listener; only the server's TLS stack differs, and the failures recorded here are the client's.
for n in ss ca exp mm; do
  docker rm -f -v kc1290-tls-$n >/dev/null 2>&1 || true
  case $n in ss) p=2484; c=ss.pem;; ca) p=2485; c=ca-srv.pem;; exp) p=2486; c=exp-srv.pem;; mm) p=2487; c=mm-srv.pem;; esac
  cat $c rootca.pem > chain-$n.pem
  docker run -d --name kc1290-tls-$n --network container:$DB -v "$OUT":/tls:ro alpine/socat \
    OPENSSL-LISTEN:$p,fork,reuseaddr,cert=/tls/chain-$n.pem,key=/tls/$n.key,verify=0 TCP:127.0.0.1:1521 >/dev/null
done
sleep 3
docker ps --filter name=kc1290-tls --format '{{.Names}} {{.Status}}'

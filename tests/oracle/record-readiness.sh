#!/bin/sh
# Records what Keycloak 26.5.3 answers on /health/ready, /health and /health/live (management interface) against Oracle
# Database Free while the database is up, stopped and started again. RUN ON A NATIVE amd64 HOST (a dc-pool
# stand), never emulated. Needs docker, curl. ojdbc17 and orai18n come from Maven Central into a temporary providers/
# directory, never into the repository. Writes readiness.raw.txt to the current directory (the test `record_readiness`
# of tests/oracle_readiness.rs turns it into readiness.golden.json). Removes its containers and network.
set -eu
DB_IMG=${DB_IMG:-gvenzl/oracle-free:23-slim}
KC=quay.io/keycloak/keycloak:26.5.3
MVN=https://repo1.maven.org/maven2/com/oracle/database
V=23.26.4.0.0
PW='Kc_Passw0rd1'
net=kc1324-net; n=kc1324-oracledb; o=kc1324-oracle
prov=$(mktemp -d)
cleanup() { docker rm -f -v "$o" "$n" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$prov"; }
trap cleanup EXIT
cleanup
prov=$(mktemp -d)
for a in jdbc/ojdbc17 nls/orai18n; do f=$(basename "$a")-$V.jar; curl -fsS -o "$prov/$f" "$MVN/$a/$V/$f"; done
chmod 755 "$prov"; chmod 644 "$prov"/*.jar
docker network create "$net" >/dev/null
docker run -d --name "$n" --network "$net" -e ORACLE_PASSWORD="$PW" "$DB_IMG" >/dev/null
for i in $(seq 1 120); do docker logs "$n" 2>&1 | grep -q "DATABASE IS READY TO USE" && break; sleep 5; done
sq() { docker exec -i "$n" sqlplus -s -L "sys/$PW@//localhost:1521/FREEPDB1 as sysdba"; }
printf "CREATE USER oracle1324 IDENTIFIED BY kc;\nGRANT CONNECT, RESOURCE, UNLIMITED TABLESPACE TO oracle1324;\n" | sq >/dev/null
# The JVM would cache a failed lookup of the stopped container's name for 10 s (`java.security`); that is not Keycloak's
# answer, so the cache is off, as in tests/postgres.rs's readiness runs.
echo "networkaddress.cache.negative.ttl=0" > "$PWD/negative-dns-cache-off.security"
docker run -d --name "$o" --network "$net" -p 127.0.0.1:9001:9001 -v "$prov:/opt/keycloak/providers:ro" \
  -v "$PWD/negative-dns-cache-off.security:/tmp/negative-dns-cache-off.security:ro" \
  -e JAVA_OPTS_APPEND=-Djava.security.properties=/tmp/negative-dns-cache-off.security -e KC_DB=oracle \
  -e KC_DB_URL="jdbc:oracle:thin:@//$n:1521/FREEPDB1" -e KC_DB_USERNAME=oracle1324 -e KC_DB_PASSWORD=kc \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  "$KC" start-dev --db=oracle --http-port=8081 --health-enabled=true --metrics-enabled=true --http-management-port=9001 >/dev/null
for i in $(seq 1 150); do docker logs "$o" 2>&1 | grep -q "Listening on" && break; sleep 3; done
docker logs "$o" 2>&1 | grep -q "Listening on"
out=readiness.raw.txt; : > $out
raw() { curl -s -i -m 60 -X "$1" $( [ "$1" = HEAD ] && echo "-I" ) "http://127.0.0.1:9001$2" || true; }
rec() { printf '@@ %s %s %s\n' "$1" "$2" "$3" >> $out; s=$(date +%s); raw "$2" "$3" >> $out; printf '\n@@ took %s\n' "$(( $(date +%s) - s ))" >> $out; }
up() { for i in $(seq 1 90); do printf 'SELECT 1 FROM dual;\n' | sq >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
rec "up (warm-up)" GET /health/ready
for p in /health/ready /health /health/live /health/started; do rec up GET $p; done
rec up HEAD /health/ready
docker stop "$n" >/dev/null
for p in /health/ready /health/ready /health /health/live /health/started; do rec stopped GET $p; done
rec stopped HEAD /health/ready
docker start "$n" >/dev/null
up
for i in 1 2 3 4 5; do rec "started again" GET /health/ready; sleep 2; done
rec "started again" GET /health
docker logs "$o" > oracle.log 2>&1

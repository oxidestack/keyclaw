#!/bin/sh
# Prepares the Oracle stand for tests/oracle_clob.rs. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never
# emulated. Needs docker, curl. Starts Oracle Database Free (container kc1321-oracledb, 127.0.0.1:1521 and :8081, system /
# Kc_Passw0rd1, service FREEPDB1) and, in its network, the oracle (quay.io/keycloak/keycloak:26.5.3, start-dev on :8081,
# ojdbc17 and orai18n fetched from Maven Central into a temporary providers dir, never kept) on user ORACLE1321, and LEAVES
# BOTH RUNNING. The golden `clob.golden.txt` is then written from this Mac through
#   ssh -L 1521:127.0.0.1:1521 -L 8081:127.0.0.1:8081 (ServerAliveInterval=15) with
#   KEYCLOAK_RS_ORACLE=1 KEYCLOAK_RS_ORACLE_PORT=1521 KEYCLOAK_RS_ORACLE_ORACLE_USER=ORACLE1321 \
#     KEYCLOAK_RS_ORACLE_ORACLE_HTTP=8081 cargo test --test oracle_clob record_clob
# Cleanup: `docker rm -f -v kc1321-oracle kc1321-oracledb`.
set -eu
DB_IMG=${DB_IMG:-gvenzl/oracle-free:23-slim}
KC=quay.io/keycloak/keycloak:26.5.3
MVN=https://repo1.maven.org/maven2/com/oracle/database
V=23.26.4.0.0
PW='Kc_Passw0rd1'
n=kc1321-oracledb
prov=$(mktemp -d)
for a in jdbc/ojdbc17 nls/orai18n; do f=$(basename "$a")-$V.jar; curl -fsS -o "$prov/$f" "$MVN/$a/$V/$f"; done
chmod 755 "$prov"; chmod 644 "$prov"/*.jar
docker rm -f -v "$n" >/dev/null 2>&1 || true
docker run -d --name "$n" -p 127.0.0.1:1521:1521 -p 127.0.0.1:8081:8081 -e ORACLE_PASSWORD="$PW" "$DB_IMG" >/dev/null
for i in $(seq 1 120); do docker logs "$n" 2>&1 | grep -q "DATABASE IS READY TO USE" && break; sleep 5; done
printf "CREATE USER oracle1321 IDENTIFIED BY kc;\nGRANT CONNECT, RESOURCE, UNLIMITED TABLESPACE TO oracle1321;\n" |
  docker exec -i "$n" sqlplus -s -L "sys/$PW@//localhost:1521/FREEPDB1 as sysdba" >/dev/null
docker run -d --name kc1321-oracle --network container:"$n" -v "$prov:/opt/keycloak/providers:ro" -e KC_DB=oracle \
  -e KC_DB_URL="jdbc:oracle:thin:@//localhost:1521/FREEPDB1" -e KC_DB_USERNAME=oracle1321 -e KC_DB_PASSWORD=kc \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$KC" start-dev --db=oracle --http-port=8081 >/dev/null
for i in $(seq 1 150); do docker logs kc1321-oracle 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' kc1321-oracle)" = true ] || break; sleep 3; done
docker logs kc1321-oracle > oracle-start.log 2>&1
grep -c "Listening on" oracle-start.log
# the providers dir stays for the running oracle; it dies with the stand

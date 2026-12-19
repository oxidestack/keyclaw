#!/bin/sh
# Prepares the Oracle stand for tests/oracle_store.rs. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never
# emulated. Needs docker, curl. Starts Oracle Database Free (container kc1319-oracledb, 127.0.0.1:1521, system / Kc_Passw0rd1,
# service FREEPDB1), then lets the oracle (quay.io/keycloak/keycloak:26.5.3, start-dev, ojdbc17 and orai18n fetched from
# Maven Central into a temporary providers dir, never kept) initialise the schema of user ORACLE1319 and create its master
# realm, and stops the oracle. The golden `master-rows.golden.txt` is then written by
#   KEYCLOAK_RS_ORACLE=1 KEYCLOAK_RS_ORACLE_PORT=<tunnel> KEYCLOAK_RS_ORACLE_ORACLE_USER=ORACLE1319 \
#     cargo test --test oracle_store record_master_rows
# from this Mac through `ssh -L <tunnel>:127.0.0.1:1521`. Cleanup: `docker rm -f -v kc1319-oracledb`.
set -eu
DB_IMG=${DB_IMG:-gvenzl/oracle-free:23-slim}
KC=quay.io/keycloak/keycloak:26.5.3
MVN=https://repo1.maven.org/maven2/com/oracle/database
V=23.26.4.0.0
PW='Kc_Passw0rd1'
n=kc1319-oracledb
prov=$(mktemp -d)
for a in jdbc/ojdbc17 nls/orai18n; do f=$(basename "$a")-$V.jar; curl -fsS -o "$prov/$f" "$MVN/$a/$V/$f"; done
chmod 755 "$prov"; chmod 644 "$prov"/*.jar
docker rm -f -v "$n" >/dev/null 2>&1 || true
docker run -d --name "$n" -p 127.0.0.1:1521:1521 -e ORACLE_PASSWORD="$PW" "$DB_IMG" >/dev/null
for i in $(seq 1 120); do docker logs "$n" 2>&1 | grep -q "DATABASE IS READY TO USE" && break; sleep 5; done
printf "CREATE USER oracle1319 IDENTIFIED BY kc;\nGRANT CONNECT, RESOURCE, UNLIMITED TABLESPACE TO oracle1319;\n" |
  docker exec -i "$n" sqlplus -s -L "sys/$PW@//localhost:1521/FREEPDB1 as sysdba" >/dev/null
docker run -d --name kc1319-oracle --network container:"$n" -v "$prov:/opt/keycloak/providers:ro" -e KC_DB=oracle \
  -e KC_DB_URL="jdbc:oracle:thin:@//localhost:1521/FREEPDB1" -e KC_DB_USERNAME=oracle1319 -e KC_DB_PASSWORD=kc \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$KC" start-dev --db=oracle --http-port=8081 >/dev/null
for i in $(seq 1 150); do docker logs kc1319-oracle 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' kc1319-oracle)" = true ] || break; sleep 3; done
docker logs kc1319-oracle > oracle-start.log 2>&1
docker rm -f -v kc1319-oracle >/dev/null
rm -rf "$prov"
grep -c "Listening on" oracle-start.log

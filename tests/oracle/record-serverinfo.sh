#!/bin/sh
# Records what the oracle (26.5.3, db=oracle, ojdbc17 23.26.4.0.0 in providers/) answers for GET /admin/serverinfo's
# connectionsJpa operationalInfo on Oracle Database Free. RUN ON A NATIVE amd64 HOST (a dc-pool stand),
# never emulated. Needs docker, curl, jq. Writes serverinfo.json (the whole answer), server-version.txt (v$version,
# product_component_version) and oracle-start.log to the current directory. Cleanup: removes both containers.
set -eu
DB_IMG=${DB_IMG:-gvenzl/oracle-free:23-slim}
KC=quay.io/keycloak/keycloak:26.5.3
MVN=https://repo1.maven.org/maven2/com/oracle/database
V=23.26.4.0.0
PW='Kc_Passw0rd1'
n=kc1323-oracledb
prov=$(mktemp -d)
for a in jdbc/ojdbc17 nls/orai18n; do f=$(basename "$a")-$V.jar; curl -fsS -o "$prov/$f" "$MVN/$a/$V/$f"; done
chmod 755 "$prov"; chmod 644 "$prov"/*.jar
docker rm -f -v "$n" kc1323-oracle >/dev/null 2>&1 || true
docker run -d --name "$n" -p 127.0.0.1:1521:1521 -p 127.0.0.1:8081:8081 -e ORACLE_PASSWORD="$PW" "$DB_IMG" >/dev/null
for i in $(seq 1 120); do docker logs "$n" 2>&1 | grep -q "DATABASE IS READY TO USE" && break; sleep 5; done
sq() { docker exec -i "$n" sqlplus -s -L "sys/$PW@//localhost:1521/FREEPDB1 as sysdba"; }
printf "CREATE USER oracle1323 IDENTIFIED BY kc;\nGRANT CONNECT, RESOURCE, UNLIMITED TABLESPACE TO oracle1323;\n" | sq >/dev/null
docker run -d --name kc1323-oracle --network container:"$n" -v "$prov:/opt/keycloak/providers:ro" -e KC_DB=oracle \
  -e KC_DB_URL="jdbc:oracle:thin:@//localhost:1521/FREEPDB1" -e KC_DB_USERNAME=oracle1323 -e KC_DB_PASSWORD=kc \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$KC" start-dev --db=oracle --http-port=8081 >/dev/null
for i in $(seq 1 200); do docker logs kc1323-oracle 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' kc1323-oracle)" = true ] || break; sleep 3; done
printf "SET HEADING OFF PAGESIZE 0 FEEDBACK OFF LINESIZE 300\nSELECT banner FROM v\$version;\nSELECT banner_full FROM v\$version;\nSELECT product||'|'||version||'|'||version_full FROM product_component_version;\n" | sq > server-version.txt
T=$(curl -s -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password http://127.0.0.1:8081/realms/master/protocol/openid-connect/token | jq -r .access_token)
curl -s -H "Authorization: Bearer $T" http://127.0.0.1:8081/admin/serverinfo > serverinfo.json
docker logs kc1323-oracle > oracle-start.log 2>&1
docker rm -f -v kc1323-oracle "$n" >/dev/null
rm -rf "$prov"

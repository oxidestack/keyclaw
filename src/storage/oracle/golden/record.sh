#!/bin/sh
# Re-records the Oracle goldens from the oracle. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never
# emulated. Needs docker, curl. Usage:  record.sh <outdir>
# Writes into <outdir>: update-script-oracle.sql (the oracle's `updateSQL` export on an empty schema),
# schema-oracle.txt (columns, indexes, constraints, DATABASECHANGELOG, lock and MIGRATION_MODEL rows after a real
# automatic start), images.txt (image digests), server-version.txt, jars.txt (Maven coordinates and SHA-1 of the JDBC
# jars, which are fetched into a temporary providers dir and never kept).
set -eu
out=${1:?outdir}; mkdir -p "$out"; out=$(cd "$out" && pwd)
DB_IMG=${DB_IMG:-gvenzl/oracle-free:23-slim}
KC_IMG=quay.io/keycloak/keycloak:26.5.3
MVN=https://repo1.maven.org/maven2/com/oracle/database
JDBC_VERSION=${JDBC_VERSION:-23.26.4.0.0}   # Maven Central's release of ojdbc17 and orai18n on 2026-11-21
PW='Kc_Passw0rd1'
n=kc1273-oracledb; k=kc1273-oracle; net=kc1273-net
prov=$(mktemp -d); exp=$out/x
cleanup() { docker rm -f -v "$k" "$k-x" "$n" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$prov"; }
trap cleanup EXIT; cleanup
mkdir -p "$prov"
docker pull -q "$DB_IMG" >/dev/null; docker pull -q "$KC_IMG" >/dev/null
{ echo "$DB_IMG $(docker image inspect --format '{{index .RepoDigests 0}}' "$DB_IMG")"
  echo "$KC_IMG $(docker image inspect --format '{{index .RepoDigests 0}}' "$KC_IMG")"; } > "$out/images.txt"
# the JDBC driver, as upstream's OracleTest.CopyOracleJdbcDriver fetches it
: > "$out/jars.txt"
for a in jdbc/ojdbc17 nls/orai18n; do
  v=$JDBC_VERSION
  f=$(basename "$a")-$v.jar
  curl -fsS -o "$prov/$f" "$MVN/$a/$v/$f"
  echo "com.oracle.database.$a:$v sha1=$(sha1sum "$prov/$f" | cut -d' ' -f1)" >> "$out/jars.txt"
done
chmod 755 "$prov"; chmod 644 "$prov"/*.jar
docker network create "$net" >/dev/null
docker run -d --name "$n" --network "$net" -e ORACLE_PASSWORD="$PW" -e APP_USER=keycloak -e APP_USER_PASSWORD=kc "$DB_IMG" >/dev/null
for i in $(seq 1 120); do docker logs "$n" 2>&1 | grep -q "DATABASE IS READY TO USE" && break; sleep 5; done
sq() { docker exec -i "$n" sqlplus -s -L "keycloak/kc@//localhost:1521/FREEPDB1"; }
sqsys() { docker exec -i "$n" sqlplus -s -L "sys/$PW@//localhost:1521/FREEPDB1 as sysdba"; }
fmt='set pagesize 0 linesize 4000 trimspool on feedback off heading off long 100000 longchunksize 100000 colsep "|" verify off'
echo "$fmt
SELECT banner_full FROM v\$version;" | sqsys > "$out/server-version.txt"
URL="jdbc:oracle:thin:@//$n:1521/FREEPDB1"
kcenv="-e KC_DB=oracle -e KC_DB_URL=$URL -e KC_DB_USERNAME=keycloak -e KC_DB_PASSWORD=kc"
# 1. the updateSQL export: manual migration on an empty schema
mkdir -p "$exp"; chmod 777 "$exp"
docker run --name "$k-x" --network "$net" -v "$prov:/opt/keycloak/providers:ro" -v "$exp:/export" $kcenv "$KC_IMG" start-dev --db=oracle \
  --spi-connections-jpa-quarkus-migration-strategy=manual --spi-connections-jpa-quarkus-initialize-empty=false \
  --spi-connections-jpa-quarkus-migration-export=/export/update.sql > "$out/oracle-manual.log" 2>&1 || true
docker rm -f -v "$k-x" >/dev/null
mv "$exp/update.sql" "$out/update-script-oracle.sql"; rmdir "$exp"
# 2. a real automatic start on the still-empty schema
docker run -d --name "$k" --network "$net" -v "$prov:/opt/keycloak/providers:ro" $kcenv -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin -e KC_HEALTH_ENABLED=true "$KC_IMG" start-dev --db=oracle >/dev/null
for i in $(seq 1 120); do docker logs "$k" 2>&1 | grep -q "Listening on" && break; sleep 3; done
docker logs "$k" > "$out/oracle-start.log" 2>&1
docker stop "$k" >/dev/null
Q() { { echo "$fmt"; echo "$1"; } | sq; }
{
sed 's/^/-- image: /' "$out/images.txt"
echo "-- columns"
Q "SET SERVEROUTPUT ON SIZE UNLIMITED FORMAT TRUNCATED
BEGIN FOR r IN (SELECT * FROM user_tab_columns WHERE table_name IN (SELECT table_name FROM user_tables) ORDER BY table_name, column_id) LOOP
  DBMS_OUTPUT.PUT_LINE(r.table_name||'|'||r.column_id||'|'||r.column_name||'|'||r.data_type||'|'||r.data_length||'|'||r.char_length||'|'||r.char_used||'|'||NVL(TO_CHAR(r.data_precision),'NULL')||'|'||NVL(TO_CHAR(r.data_scale),'NULL')||'|'||r.nullable||'|'||NVL(TRIM(r.data_default),'NULL'));
END LOOP; END;
/"
echo "-- indexes"
Q "SELECT i.table_name||'|'||i.index_name||'|'||i.index_type||'|'||i.uniqueness||'|'||(SELECT LISTAGG(c.column_name || ' ' || c.descend, ',') WITHIN GROUP (ORDER BY c.column_position) FROM user_ind_columns c WHERE c.index_name=i.index_name) FROM user_indexes i ORDER BY i.table_name, i.index_name;"
echo "-- constraints"
Q "SELECT c.table_name||'|'||c.constraint_name||'|'||c.constraint_type||'|'||NVL(c.r_constraint_name,'NULL')||'|'||NVL(c.delete_rule,'NULL')||'|'||(SELECT LISTAGG(cc.column_name, ',') WITHIN GROUP (ORDER BY cc.position) FROM user_cons_columns cc WHERE cc.constraint_name=c.constraint_name) FROM user_constraints c WHERE c.constraint_type IN ('P','U','R') ORDER BY c.table_name, c.constraint_name;"
echo "-- DATABASECHANGELOG"
Q "SELECT ID||'|'||AUTHOR||'|'||FILENAME||'|'||ORDEREXECUTED||'|'||MD5SUM||'|'||DESCRIPTION||'|'||COMMENTS||'|'||EXECTYPE||'|'||NVL(CONTEXTS,'NULL')||'|'||NVL(LABELS,'NULL')||'|'||LIQUIBASE||'|'||NVL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED;"
echo "-- DATABASECHANGELOGLOCK"
Q "SELECT ID||'|'||LOCKED||'|'||NVL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID;"
echo "-- MIGRATION_MODEL"
Q "SELECT ID||'|'||VERSION FROM MIGRATION_MODEL;"
echo "-- database"
Q "SELECT parameter||'|'||value FROM nls_database_parameters WHERE parameter IN ('NLS_CHARACTERSET','NLS_NCHAR_CHARACTERSET','NLS_LENGTH_SEMANTICS','NLS_SORT','NLS_COMP') ORDER BY parameter;"
} > "$out/schema-oracle.txt"

#!/bin/sh
# Records the Oracle upgrade fixtures and goldens. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never
# emulated. Needs docker and curl. Usage:  record-upgrade.sh <outdir> [version...]   (default: 23.0.7 24.0.5 25.0.6 26.0.8 26.2.5)
# For every old version V: a real Keycloak V initialises a user (schema) on Oracle Database Free; its Data Pump export is the
# fixture `old-V.dmp.gz` (tests/oracle_upgrade.rs reloads it with tests/oracle/import-fixture.sh); the oracle
# (quay.io/keycloak/keycloak:26.5.3, default `update` strategy) updates an import of it and the schema is dumped as
# src/storage/oracle/golden/record.sh does, plus the data counts of data-queries.txt (`upgrade-V.golden.txt`); a second
# import gets `manual` and the script it writes is kept (`manual-V.golden.sql`).
set -eu
out=${1:?outdir}; shift; mkdir -p "$out"; out=$(cd "$out" && pwd)
VERSIONS=${*:-23.0.7 24.0.5 25.0.6 26.0.8 26.2.5}
here=$(cd "$(dirname "$0")" && pwd)
DB_IMG=${DB_IMG:-gvenzl/oracle-free:23-slim}
KC_NEW=quay.io/keycloak/keycloak:26.5.3
MVN=https://repo1.maven.org/maven2/com/oracle/database
JDBC_VERSION=${JDBC_VERSION:-23.26.4.0.0}
PW='Kc_Passw0rd1'
n=kc1276-oracledb; net=kc1276-net
prov=$out/providers
cleanup() { docker ps -aq --filter name=kc1276- | xargs -r docker rm -f -v >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT; cleanup
mkdir -p "$prov"
for a in jdbc/ojdbc17 nls/orai18n; do
  f=$(basename "$a")-$JDBC_VERSION.jar
  [ -f "$prov/$f" ] || curl -fsS -o "$prov/$f" "$MVN/$a/$JDBC_VERSION/$f"
done
chmod 755 "$prov"; chmod 644 "$prov"/*.jar
docker network create "$net" >/dev/null
docker run -d --name "$n" --network "$net" -p 127.0.0.1:11521:1521 -e ORACLE_PASSWORD="$PW" "$DB_IMG" >/dev/null
for i in $(seq 1 120); do docker logs "$n" 2>&1 | grep -q "DATABASE IS READY TO USE" && break; sleep 5; done
sqsys() { docker exec -i "$n" sqlplus -s -L "sys/$PW@//localhost:1521/FREEPDB1 as sysdba"; }
sqas() { docker exec -i "$n" sqlplus -s -L "$1/kc@//localhost:1521/FREEPDB1"; }
fmt='set pagesize 0 linesize 4000 trimspool on feedback off heading off long 100000 longchunksize 100000 colsep "|" verify off'
mkuser() { printf 'CREATE USER %s IDENTIFIED BY kc;\nGRANT CONNECT, RESOURCE, UNLIMITED TABLESPACE TO %s;\n' "$1" "$1" | sqsys >/dev/null; }
kc() { # image user name [extra args...] -> runs start-dev until "Listening on", stops it
  img=$1; u=$2; name=$3; shift 3
  docker run -d --name "$name" --network "$net" -v "$prov:/opt/keycloak/providers:ro" -e KC_DB=oracle \
    -e KC_DB_URL="jdbc:oracle:thin:@//$n:1521/FREEPDB1" -e KC_DB_USERNAME="$u" -e KC_DB_PASSWORD=kc \
    -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    "$img" start-dev --db=oracle "$@" >/dev/null
  for i in $(seq 1 150); do docker logs "$name" 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || break; sleep 3; done
  docker logs "$name" > "$out/$name.log" 2>&1
  docker rm -f -v "$name" >/dev/null
}
dump() { # user -> stdout, the format of golden/record.sh followed by the data counts
Q() { { echo "$fmt"; echo "$2"; } | sqas "$1"; }
u=$1
echo "-- columns"
Q $u "SET SERVEROUTPUT ON SIZE UNLIMITED FORMAT TRUNCATED
BEGIN FOR r IN (SELECT * FROM user_tab_columns WHERE table_name IN (SELECT table_name FROM user_tables) ORDER BY table_name, column_id) LOOP
  DBMS_OUTPUT.PUT_LINE(r.table_name||'|'||r.column_id||'|'||r.column_name||'|'||r.data_type||'|'||r.data_length||'|'||r.char_length||'|'||r.char_used||'|'||NVL(TO_CHAR(r.data_precision),'NULL')||'|'||NVL(TO_CHAR(r.data_scale),'NULL')||'|'||r.nullable||'|'||NVL(TRIM(r.data_default),'NULL'));
END LOOP; END;
/"
echo "-- indexes"
Q $u "SELECT i.table_name||'|'||i.index_name||'|'||i.index_type||'|'||i.uniqueness||'|'||(SELECT LISTAGG(c.column_name || ' ' || c.descend, ',') WITHIN GROUP (ORDER BY c.column_position) FROM user_ind_columns c WHERE c.index_name=i.index_name) FROM user_indexes i ORDER BY i.table_name, i.index_name;"
echo "-- constraints"
Q $u "SELECT c.table_name||'|'||c.constraint_name||'|'||c.constraint_type||'|'||NVL(c.r_constraint_name,'NULL')||'|'||NVL(c.delete_rule,'NULL')||'|'||(SELECT LISTAGG(cc.column_name, ',') WITHIN GROUP (ORDER BY cc.position) FROM user_cons_columns cc WHERE cc.constraint_name=c.constraint_name) FROM user_constraints c WHERE c.constraint_type IN ('P','U','R') ORDER BY c.table_name, c.constraint_name;"
echo "-- DATABASECHANGELOG"
Q $u "SELECT ID||'|'||AUTHOR||'|'||FILENAME||'|'||ORDEREXECUTED||'|'||MD5SUM||'|'||DESCRIPTION||'|'||COMMENTS||'|'||EXECTYPE||'|'||NVL(CONTEXTS,'NULL')||'|'||NVL(LABELS,'NULL')||'|'||LIQUIBASE||'|'||NVL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED;"
echo "-- DATABASECHANGELOGLOCK"
Q $u "SELECT ID||'|'||LOCKED||'|'||NVL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID;"
echo "-- MIGRATION_MODEL"
Q $u "SELECT ID||'|'||VERSION FROM MIGRATION_MODEL;"
echo "-- database"
Q $u "SELECT parameter||'|'||value FROM nls_database_parameters WHERE parameter IN ('NLS_CHARACTERSET','NLS_NCHAR_CHARACTERSET','NLS_LENGTH_SEMANTICS','NLS_SORT','NLS_COMP') ORDER BY parameter;"
echo "-- data"
while IFS= read -r q; do [ -n "$q" ] && Q $u "$q;"; done < "$here/data-queries.txt"
}
dpdir=$(echo "SELECT directory_path FROM dba_directories WHERE directory_name='DATA_PUMP_DIR';" | { echo "$fmt"; cat; } | sqsys | tr -d ' \r')
for v in $VERSIONS; do
  t=$(echo "$v" | tr -d .)
  mkuser OLD$t
  kc "quay.io/keycloak/keycloak:$v" OLD$t "kc1276-init-$t"
  docker exec "$n" expdp "system/$PW@//localhost:1521/FREEPDB1" schemas=OLD$t directory=DATA_PUMP_DIR dumpfile=old-$v.dmp logfile=exp-$v.log reuse_dumpfiles=y >/dev/null
  docker cp "$n:$dpdir/old-$v.dmp" "$out/old-$v.dmp"
  gzip -9nf "$out/old-$v.dmp"
  mkuser UP$t; mkuser MAN$t
  docker exec "$n" impdp "system/$PW@//localhost:1521/FREEPDB1" directory=DATA_PUMP_DIR dumpfile=old-$v.dmp logfile=imp-up-$v.log remap_schema=OLD$t:UP$t exclude=user >/dev/null
  kc "$KC_NEW" UP$t "kc1276-upgrade-$t"
  dump UP$t > "$out/upgrade-$v.golden.txt"
  docker exec "$n" impdp "system/$PW@//localhost:1521/FREEPDB1" directory=DATA_PUMP_DIR dumpfile=old-$v.dmp logfile=imp-man-$v.log remap_schema=OLD$t:MAN$t exclude=user >/dev/null
  mkdir -p "$out/x$t"; chmod 777 "$out/x$t"
  docker run --name "kc1276-manual-$t" --network "$net" -v "$prov:/opt/keycloak/providers:ro" -v "$out/x$t:/export" -e KC_DB=oracle \
    -e KC_DB_URL="jdbc:oracle:thin:@//$n:1521/FREEPDB1" -e KC_DB_USERNAME=MAN$t -e KC_DB_PASSWORD=kc "$KC_NEW" start-dev --db=oracle \
    --spi-connections-jpa-quarkus-migration-strategy=manual --spi-connections-jpa-quarkus-initialize-empty=false \
    --spi-connections-jpa-quarkus-migration-export=/export/update.sql > "$out/manual-$t.log" 2>&1 || true
  docker rm -f -v "kc1276-manual-$t" >/dev/null
  mv "$out/x$t/update.sql" "$out/manual-$v.golden.sql" 2>/dev/null || echo "no manual script for $v" >&2
  rm -rf "$out/x$t"
  printf 'DROP USER OLD%s CASCADE;\nDROP USER UP%s CASCADE;\nDROP USER MAN%s CASCADE;\n' "$t" "$t" "$t" | sqsys >/dev/null
done

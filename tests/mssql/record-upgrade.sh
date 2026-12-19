#!/bin/sh
# Records the SQL Server upgrade fixtures and goldens. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never
# emulated. Needs docker. Usage:  record-upgrade.sh <outdir> [version...]   (default: 23.0.7 24.0.5 25.0.6 26.0.8 26.2.5)
# For every old version V: a real Keycloak V initialises a database on SQL Server 2022 (`old-V.bak`, a compressed
# backup; restored by tests/mssql_upgrade.rs from a directory the server sees, see the test header); the oracle
# (quay.io/keycloak/keycloak:26.5.3, default `update` strategy) then updates a copy and its schema is dumped in the
# format of src/storage/mssql/golden/record.sh (`upgrade-V.golden.txt`); a third copy gets `manual` and the script
# it writes is kept (`manual-V.golden.sql`).
set -eu
out=${1:?outdir}; shift; mkdir -p "$out"; out=$(cd "$out" && pwd)
VERSIONS=${*:-23.0.7 24.0.5 25.0.6 26.0.8 26.2.5}
SQL_IMG=mcr.microsoft.com/mssql/server:2022-latest
KC_NEW=quay.io/keycloak/keycloak:26.5.3
PW='Kc_Passw0rd!x'
n=kc1269-mssql; net=kc1269-net
cleanup() { docker ps -aq --filter name=kc1269- | xargs -r docker rm -f -v >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT; cleanup
mkdir -p "$out/bak"; chmod 777 "$out/bak"
docker network create "$net" >/dev/null
docker run -d --name "$n" --network "$net" -v "$out/bak:/fixtures" -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$PW" "$SQL_IMG" >/dev/null
sq() { docker exec "$n" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$PW" -h -1 -W -s '|' -b "$@"; }
for i in $(seq 1 60); do sq -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 3; done
kc() { # image db name [extra args...]  -> runs start-dev until "Listening on", stops it
  img=$1; db=$2; name=$3; shift 3
  docker run -d --name "$name" --network "$net" -e KC_DB=mssql -e KC_DB_URL="jdbc:sqlserver://$n:1433;databaseName=$db;encrypt=false" \
    -e KC_DB_USERNAME=sa -e KC_DB_PASSWORD="$PW" -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$img" start-dev --db=mssql "$@" >/dev/null
  for i in $(seq 1 150); do docker logs "$name" 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || break; sleep 3; done
  docker logs "$name" > "$out/$name.log" 2>&1
  docker rm -f -v "$name" >/dev/null
}
dump() { # db -> stdout, the format of golden/record.sh
Q() { sq -d "$1" -Q "SET NOCOUNT ON; $2"; }
d=$1
echo "-- columns"
Q $d "SELECT t.name, c.column_id, c.name, ty.name, c.max_length, c.precision, c.scale, c.is_nullable, c.is_identity, ISNULL(c.collation_name,'NULL'), ISNULL(dc.definition,'NULL') FROM sys.tables t JOIN sys.columns c ON c.object_id=t.object_id JOIN sys.types ty ON ty.user_type_id=c.user_type_id LEFT JOIN sys.default_constraints dc ON dc.parent_object_id=c.object_id AND dc.parent_column_id=c.column_id ORDER BY t.name COLLATE Latin1_General_BIN, c.column_id"
echo "-- indexes"
Q $d "SELECT t.name, i.name, i.type_desc, i.is_unique, i.is_primary_key, ISNULL(i.filter_definition,'NULL'), STRING_AGG(CONCAT(col.name, CASE WHEN ic.is_descending_key=1 THEN ' DESC' ELSE '' END, CASE WHEN ic.is_included_column=1 THEN ' INCLUDE' ELSE '' END), ',') WITHIN GROUP (ORDER BY ic.is_included_column, ic.key_ordinal, ic.index_column_id) FROM sys.tables t JOIN sys.indexes i ON i.object_id=t.object_id JOIN sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id JOIN sys.columns col ON col.object_id=ic.object_id AND col.column_id=ic.column_id WHERE i.type>0 GROUP BY t.name, i.name, i.type_desc, i.is_unique, i.is_primary_key, i.filter_definition ORDER BY t.name COLLATE Latin1_General_BIN, i.name COLLATE Latin1_General_BIN"
echo "-- foreign keys"
Q $d "SELECT OBJECT_NAME(fk.parent_object_id) AS tn, fk.name AS fn, OBJECT_NAME(fk.referenced_object_id) AS rn, fk.delete_referential_action_desc, fk.update_referential_action_desc FROM sys.foreign_keys fk ORDER BY 1, 2"
echo "-- check and unique constraints"
Q $d "SELECT OBJECT_NAME(parent_object_id) AS tn, name AS cn, type_desc FROM sys.objects WHERE type IN ('C','UQ') ORDER BY 1, 2"
echo "-- DATABASECHANGELOG"
Q $d "SELECT ID,AUTHOR,FILENAME,ORDEREXECUTED,MD5SUM,DESCRIPTION,COMMENTS,EXECTYPE,ISNULL(CONTEXTS,'NULL'),ISNULL(LABELS,'NULL'),LIQUIBASE,ISNULL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED"
echo "-- DATABASECHANGELOGLOCK"
Q $d "SELECT ID,LOCKED,ISNULL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID"
echo "-- MIGRATION_MODEL"
Q $d "SELECT ID,VERSION FROM MIGRATION_MODEL"
echo "-- database"
Q $d "SELECT name, collation_name, compatibility_level FROM sys.databases WHERE name='$d'"
echo "-- data"
Q $d "SELECT 'realms', COUNT(*) FROM REALM"
Q $d "SELECT 'required_actions', ALIAS, COUNT(*) FROM REQUIRED_ACTION_PROVIDER GROUP BY ALIAS ORDER BY ALIAS"
Q $d "SELECT 'scopes', NAME, COUNT(*) FROM CLIENT_SCOPE GROUP BY NAME ORDER BY NAME"
Q $d "SELECT 'client_attributes', NAME, VALUE, COUNT(*) FROM CLIENT_ATTRIBUTES GROUP BY NAME, VALUE ORDER BY NAME, VALUE"
Q $d "SELECT 'components', PROVIDER_TYPE, ISNULL(NAME,'NULL'), COUNT(*) FROM COMPONENT GROUP BY PROVIDER_TYPE, NAME ORDER BY PROVIDER_TYPE, NAME"
Q $d "SELECT 'realm_attributes', NAME, VALUE, COUNT(*) FROM REALM_ATTRIBUTE GROUP BY NAME, VALUE ORDER BY NAME, VALUE"
}
restore() { # bak db
  sq -Q "RESTORE DATABASE [$2] FROM DISK='/fixtures/$1' WITH MOVE 'keycloak_old' TO '/var/opt/mssql/data/$2.mdf', MOVE 'keycloak_old_log' TO '/var/opt/mssql/data/$2_log.ldf', REPLACE" >/dev/null 2>&1 || {
    files=$(sq -Q "SET NOCOUNT ON; RESTORE FILELISTONLY FROM DISK='/fixtures/$1'" | cut -d'|' -f1 | tr '\n' ' '); set -- "$1" "$2" $files
    sq -Q "RESTORE DATABASE [$2] FROM DISK='/fixtures/$1' WITH MOVE '$3' TO '/var/opt/mssql/data/$2.mdf', MOVE '$4' TO '/var/opt/mssql/data/$2_log.ldf', REPLACE"; }
}
{ echo "$SQL_IMG $(docker image inspect --format '{{index .RepoDigests 0}}' "$SQL_IMG" 2>/dev/null || echo)"; } > "$out/images.txt"
for v in $VERSIONS; do
  t=$(echo "$v" | tr -d .)
  sq -Q "CREATE DATABASE old$t"
  # XA transactions need SQL Server's XA procedures (24 and older enlist an XA resource: XAER_RMERR); the old versions run without.
  kc "quay.io/keycloak/keycloak:$v" "old$t" "kc1269-init-$t" --transaction-xa-enabled=false
  sq -Q "BACKUP DATABASE old$t TO DISK='/fixtures/old-$v.bak' WITH COMPRESSION, INIT"
  sq -Q "DROP DATABASE old$t"
  restore "old-$v.bak" "up$t"
  kc "$KC_NEW" "up$t" "kc1269-upgrade-$t"
  dump "up$t" > "$out/upgrade-$v.golden.txt"
  restore "old-$v.bak" "man$t"
  mkdir -p "$out/x$t"; chmod 777 "$out/x$t"
  docker run --name "kc1269-manual-$t" --network "$net" -v "$out/x$t:/export" -e KC_DB=mssql -e KC_DB_URL="jdbc:sqlserver://$n:1433;databaseName=man$t;encrypt=false" \
    -e KC_DB_USERNAME=sa -e KC_DB_PASSWORD="$PW" "$KC_NEW" start-dev --db=mssql --spi-connections-jpa-quarkus-migration-strategy=manual \
    --spi-connections-jpa-quarkus-initialize-empty=false --spi-connections-jpa-quarkus-migration-export=/export/update.sql > "$out/manual-$t.log" 2>&1 || true
  docker rm -f -v "kc1269-manual-$t" >/dev/null
  mv "$out/x$t/update.sql" "$out/manual-$v.golden.sql" 2>/dev/null || echo "no manual script for $v" >&2
  rm -rf "$out/x$t"
  sq -Q "DROP DATABASE up$t; DROP DATABASE man$t"
done

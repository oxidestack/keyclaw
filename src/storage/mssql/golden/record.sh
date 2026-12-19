#!/bin/sh
# Re-records the SQL Server goldens from the oracle. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never
# emulated: mssql/server has no arm64 image. Needs docker. Usage:  record.sh <outdir>
# Writes into <outdir>: update-script-mssql.sql (the oracle's `updateSQL` export on an empty database),
# schema-mssql.txt (tables, columns, indexes, constraints, DATABASECHANGELOG, lock and MIGRATION_MODEL rows after a
# real automatic start) and images.txt (the image digests used).
set -eu
out=${1:?outdir}; mkdir -p "$out"
SQL_IMG=mcr.microsoft.com/mssql/server:2022-latest
KC_IMG=quay.io/keycloak/keycloak:26.5.3
PW='Kc_Passw0rd!x'
n=kc1266-mssql; k=kc1266-oracle; net=kc1266-net
cleanup() { docker rm -f -v "$k" "$n" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT; cleanup
docker pull -q "$SQL_IMG" >/dev/null; docker pull -q "$KC_IMG" >/dev/null
{ echo "$SQL_IMG $(docker image inspect --format '{{index .RepoDigests 0}}' "$SQL_IMG")"
  echo "$KC_IMG $(docker image inspect --format '{{index .RepoDigests 0}}' "$KC_IMG")"; } > "$out/images.txt"
docker network create "$net" >/dev/null
docker run -d --name "$n" --network "$net" -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$PW" "$SQL_IMG" >/dev/null
sq() { docker exec "$n" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$PW" -h -1 -W -s '|' -b "$@"; }
for i in $(seq 1 60); do sq -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 3; done
sq -Q "SELECT @@VERSION" > "$out/server-version.txt"
sq -Q "CREATE DATABASE keycloak"
# 1. the updateSQL export: manual migration on an empty database writes keycloak-database-update.sql
mkdir -p "$out/x"; chmod 777 "$out/x"
docker run --name "$k-x" --network "$net" -v "$(cd "$out/x" && pwd):/export" -e KC_DB=mssql -e KC_DB_URL="jdbc:sqlserver://$n:1433;databaseName=keycloak;encrypt=false" \
  -e KC_DB_USERNAME=sa -e KC_DB_PASSWORD="$PW" "$KC_IMG" start-dev --db=mssql --spi-connections-jpa-quarkus-migration-strategy=manual \
  --spi-connections-jpa-quarkus-initialize-empty=false --spi-connections-jpa-quarkus-migration-export=/export/update.sql > "$out/oracle-manual.log" 2>&1 || true
docker rm -f -v "$k-x" >/dev/null
mv "$out/x/update.sql" "$out/update-script-mssql.sql"; rmdir "$out/x"
# 2. a real automatic start on the (still empty) database
docker run -d --name "$k" --network "$net" -e KC_DB=mssql -e KC_DB_URL="jdbc:sqlserver://$n:1433;databaseName=keycloak;encrypt=false" \
  -e KC_DB_USERNAME=sa -e KC_DB_PASSWORD="$PW" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -e KC_HEALTH_ENABLED=true "$KC_IMG" start-dev >/dev/null
for i in $(seq 1 120); do docker logs "$k" 2>&1 | grep -q "Listening on" && break; sleep 3; done
docker logs "$k" > "$out/oracle-start.log" 2>&1
docker stop "$k" >/dev/null
Q() { sq -d keycloak -Q "SET NOCOUNT ON; $1"; }
{
sed 's/^/-- image: /' "$out/images.txt"
echo "-- columns"
Q "SELECT t.name, c.column_id, c.name, ty.name, c.max_length, c.precision, c.scale, c.is_nullable, c.is_identity, ISNULL(c.collation_name,'NULL'), ISNULL(dc.definition,'NULL') FROM sys.tables t JOIN sys.columns c ON c.object_id=t.object_id JOIN sys.types ty ON ty.user_type_id=c.user_type_id LEFT JOIN sys.default_constraints dc ON dc.parent_object_id=c.object_id AND dc.parent_column_id=c.column_id ORDER BY t.name COLLATE Latin1_General_BIN, c.column_id"
echo "-- indexes"
Q "SELECT t.name, i.name, i.type_desc, i.is_unique, i.is_primary_key, ISNULL(i.filter_definition,'NULL'), STRING_AGG(CONCAT(col.name, CASE WHEN ic.is_descending_key=1 THEN ' DESC' ELSE '' END, CASE WHEN ic.is_included_column=1 THEN ' INCLUDE' ELSE '' END), ',') WITHIN GROUP (ORDER BY ic.is_included_column, ic.key_ordinal, ic.index_column_id) FROM sys.tables t JOIN sys.indexes i ON i.object_id=t.object_id JOIN sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id JOIN sys.columns col ON col.object_id=ic.object_id AND col.column_id=ic.column_id WHERE i.type>0 GROUP BY t.name, i.name, i.type_desc, i.is_unique, i.is_primary_key, i.filter_definition ORDER BY t.name COLLATE Latin1_General_BIN, i.name COLLATE Latin1_General_BIN"
echo "-- foreign keys"
Q "SELECT OBJECT_NAME(fk.parent_object_id) AS tn, fk.name AS fn, OBJECT_NAME(fk.referenced_object_id) AS rn, fk.delete_referential_action_desc, fk.update_referential_action_desc FROM sys.foreign_keys fk ORDER BY 1, 2"
echo "-- check and unique constraints"
Q "SELECT OBJECT_NAME(parent_object_id) AS tn, name AS cn, type_desc FROM sys.objects WHERE type IN ('C','UQ') ORDER BY 1, 2"
echo "-- DATABASECHANGELOG"
Q "SELECT ID,AUTHOR,FILENAME,ORDEREXECUTED,MD5SUM,DESCRIPTION,COMMENTS,EXECTYPE,ISNULL(CONTEXTS,'NULL'),ISNULL(LABELS,'NULL'),LIQUIBASE,ISNULL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED"
echo "-- DATABASECHANGELOGLOCK"
Q "SELECT ID,LOCKED,ISNULL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID"
echo "-- MIGRATION_MODEL"
Q "SELECT ID,VERSION FROM MIGRATION_MODEL"
echo "-- database"
Q "SELECT name, collation_name, compatibility_level FROM sys.databases WHERE name='keycloak'"
} > "$out/schema-mssql.txt"

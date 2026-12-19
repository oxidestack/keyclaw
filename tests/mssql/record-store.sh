#!/bin/sh
# Prepares the SQL Server stand for tests/mssql_store.rs. RUN ON A NATIVE amd64 HOST (a dc-pool stand),
# never emulated. Needs docker. Starts SQL Server 2022 (container kc1293-mssql, 127.0.0.1:1433, sa / Kc_Passw0rd!x),
# then lets the oracle (quay.io/keycloak/keycloak:26.5.3, start-dev) initialise the database `oracle1293` and create
# its master realm, and stops the oracle. The golden `master-rows.golden.txt` is then written by
#   KEYCLOAK_RS_MSSQL=1 KEYCLOAK_RS_MSSQL_PORT=<tunnel> KEYCLOAK_RS_MSSQL_ORACLE_DB=oracle1293 \
#     cargo test --test mssql_store record_master_rows
# from this Mac through `ssh -L <tunnel>:127.0.0.1:1433`. Cleanup: `docker rm -f -v kc1293-mssql`.
set -eu
SQL_IMG=mcr.microsoft.com/mssql/server:2022-latest
KC=quay.io/keycloak/keycloak:26.5.3
PW='Kc_Passw0rd!x'
n=kc1293-mssql
docker rm -f -v "$n" >/dev/null 2>&1 || true
docker run -d --name "$n" -p 127.0.0.1:1433:1433 -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$PW" "$SQL_IMG" >/dev/null
sq() { docker exec "$n" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$PW" -h -1 -W -b "$@"; }
for i in $(seq 1 60); do sq -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 3; done
sq -Q "CREATE DATABASE oracle1293"
docker run -d --name kc1293-oracle --network container:"$n" -e KC_DB=mssql \
  -e KC_DB_URL="jdbc:sqlserver://localhost:1433;databaseName=oracle1293;encrypt=false" \
  -e KC_DB_USERNAME=sa -e KC_DB_PASSWORD="$PW" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  "$KC" start-dev --db=mssql --http-port=8081 >/dev/null
for i in $(seq 1 150); do docker logs kc1293-oracle 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' kc1293-oracle)" = true ] || break; sleep 3; done
docker logs kc1293-oracle > oracle-start.log 2>&1
docker rm -f -v kc1293-oracle >/dev/null
grep -c "Listening on" oracle-start.log

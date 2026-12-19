#!/bin/sh
# Records what the oracle (26.5.3, db=mssql) answers for GET /admin/serverinfo's connectionsJpa operationalInfo on
# SQL Server 2022. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated. Needs docker.
# Writes serverinfo.json (the whole answer) and server-version.txt (@@VERSION, ProductVersion, Edition) to the current directory. Cleanup: removes both containers.
set -eu
SQL_IMG=mcr.microsoft.com/mssql/server:2022-latest
KC=quay.io/keycloak/keycloak:26.5.3
PW='Kc_Passw0rd!x'
n=kc1296-mssql
docker rm -f -v "$n" kc1296-oracle >/dev/null 2>&1 || true
docker run -d --name "$n" -p 127.0.0.1:1433:1433 -p 127.0.0.1:8081:8081 -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$PW" "$SQL_IMG" >/dev/null
sq() { docker exec "$n" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$PW" -h -1 -W -b "$@"; }
for i in $(seq 1 60); do sq -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 3; done
sq -Q "CREATE DATABASE oracle1296"
docker run -d --name kc1296-oracle --network container:"$n" -e KC_DB=mssql \
  -e KC_DB_URL="jdbc:sqlserver://localhost:1433;databaseName=oracle1296;encrypt=false" \
  -e KC_DB_USERNAME=sa -e KC_DB_PASSWORD="$PW" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  "$KC" start-dev --db=mssql --http-port=8081 >/dev/null
for i in $(seq 1 150); do docker logs kc1296-oracle 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' kc1296-oracle)" = true ] || break; sleep 3; done
sq -Q "SET NOCOUNT ON; SELECT @@VERSION; SELECT CAST(SERVERPROPERTY('ProductVersion') AS varchar(64)); SELECT CAST(SERVERPROPERTY('Edition') AS varchar(64))" > server-version.txt
T=$(curl -s -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password http://127.0.0.1:8081/realms/master/protocol/openid-connect/token | jq -r .access_token)
curl -s -H "Authorization: Bearer $T" http://127.0.0.1:8081/admin/serverinfo > serverinfo.json
jq -c '.systemInfo, .memoryInfo' serverinfo.json > /dev/null
docker logs kc1296-oracle > oracle-start.log 2>&1
docker rm -f -v kc1296-oracle "$n" >/dev/null

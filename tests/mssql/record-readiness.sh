#!/bin/sh
# Records what Keycloak 26.5.3 answers on /health/ready, /health and /health/live (management interface) against SQL
# Server 2022 while the database is up, stopped and started again. RUN ON A NATIVE amd64 HOST (a dc-pool
# stand), never emulated. Needs docker, curl, python3. Writes readiness.raw.txt to the current directory (the test
# `record_readiness` of tests/mssql_readiness.rs turns it into readiness.golden.json). Removes its containers and network.
set -eu
SQL_IMG=mcr.microsoft.com/mssql/server:2022-latest
KC=quay.io/keycloak/keycloak:26.5.3
PW='Kc_Passw0rd!x'
net=kc1297-net; n=kc1297-mssql; o=kc1297-oracle
cleanup() { docker rm -f -v "$o" "$n" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create "$net" >/dev/null
docker run -d --name "$n" --network "$net" -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$PW" "$SQL_IMG" >/dev/null
sq() { docker exec "$n" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$PW" -h -1 -W -b "$@"; }
for i in $(seq 1 60); do sq -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 3; done
sq -Q "CREATE DATABASE oracle1297"
# The JVM would cache a failed lookup of the stopped container's name for 10 s (`java.security`); that is not Keycloak's
# answer, so the cache is off, as in tests/postgres.rs's readiness runs.
echo "networkaddress.cache.negative.ttl=0" > "$PWD/negative-dns-cache-off.security"
docker run -d --name "$o" --network "$net" -p 127.0.0.1:9001:9001 -v "$PWD/negative-dns-cache-off.security:/tmp/negative-dns-cache-off.security:ro" \
  -e JAVA_OPTS_APPEND=-Djava.security.properties=/tmp/negative-dns-cache-off.security -e KC_DB=mssql \
  -e KC_DB_URL="jdbc:sqlserver://$n:1433;databaseName=oracle1297;encrypt=false" \
  -e KC_DB_USERNAME=sa -e KC_DB_PASSWORD="$PW" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  "$KC" start-dev --db=mssql --http-port=8081 --health-enabled=true --metrics-enabled=true --http-management-port=9001 >/dev/null
for i in $(seq 1 150); do docker logs "$o" 2>&1 | grep -q "Listening on" && break; sleep 3; done
docker logs "$o" 2>&1 | grep -q "Listening on"
out=readiness.raw.txt; : > $out
raw() { curl -s -i -m 60 -X "$1" ${1:+} $( [ "$1" = HEAD ] && echo "-I" ) "http://127.0.0.1:9001$2" || true; }
rec() { printf '@@ %s %s %s\n' "$1" "$2" "$3" >> $out; s=$(date +%s); raw "$2" "$3" >> $out; printf '\n@@ took %s\n' "$(( $(date +%s) - s ))" >> $out; }
rec "up (warm-up)" GET /health/ready
for p in /health/ready /health /health/live /health/started; do rec up GET $p; done
rec up HEAD /health/ready
docker stop "$n" >/dev/null
for p in /health/ready /health/ready /health /health/live /health/started; do rec stopped GET $p; done
rec stopped HEAD /health/ready
docker start "$n" >/dev/null
for i in $(seq 1 60); do sq -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 2; done
for i in 1 2 3 4 5; do rec "started again" GET /health/ready; sleep 2; done
rec "started again" GET /health
docker logs "$o" > oracle.log 2>&1

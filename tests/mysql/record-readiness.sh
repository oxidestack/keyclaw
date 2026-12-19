#!/bin/sh
# Records what Keycloak 26.5.3 answers on /health/ready, /health and /health/live (management interface) against
# MariaDB 11.8 or MySQL 8.4 while the database is up, stopped and started again, as
# tests/mssql/record-readiness.sh does for SQL Server. Usage: record-readiness.sh mariadb|mysql
# Native arm64 or amd64 host only (never emulated). Needs docker, curl. Writes readiness-<vendor>.raw.txt to the
# current directory (the test `record_readiness` of tests/mysql_pool.rs turns it into readiness-<vendor>.golden.json).
# The database container is published on 127.0.0.1:$DB_PORT and the oracle reaches it as host.docker.internal.
# Removes its containers.
set -eu
vendor=$1
case $vendor in
  mariadb) img=${MARIADB_IMAGE:-mariadb:11.8}; rootenv=MARIADB_ROOT_PASSWORD; cli=mariadb ;;
  mysql) img=${MYSQL_IMAGE:-mysql:8.4}; rootenv=MYSQL_ROOT_PASSWORD; cli=mysql ;;
  *) echo "mariadb or mysql" >&2; exit 2 ;;
esac
KC=quay.io/keycloak/keycloak:26.5.3
port=${DB_PORT:-33099}; mgmt=${MGMT_PORT:-9055}
n=kc1255-rec-$vendor; o=kc1255-rec-oracle-$vendor
cleanup() { docker rm -f -v "$o" "$n" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker run -d --name "$n" -p 127.0.0.1:$port:3306 -e $rootenv=root "$img" >/dev/null
sq() { docker exec "$n" $cli -uroot -proot -e "$@" 2>/dev/null; }
for i in $(seq 1 60); do sq "SELECT 1" >/dev/null && break; sleep 3; done
sq "CREATE DATABASE oracle1255"
docker run -d --name "$o" -p 127.0.0.1:$mgmt:9001 \
  -e KC_DB=$vendor -e KC_DB_URL="jdbc:$vendor://host.docker.internal:$port/oracle1255" \
  -e KC_DB_USERNAME=root -e KC_DB_PASSWORD=root -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  "$KC" start-dev --db=$vendor --http-port=8081 --health-enabled=true --metrics-enabled=true --http-management-port=9001 >/dev/null
for i in $(seq 1 200); do docker logs "$o" 2>&1 | grep -q "Listening on" && break; sleep 3; done
docker logs "$o" 2>&1 | grep -q "Listening on"
out=readiness-$vendor.raw.txt; : > $out
raw() { if [ "$1" = HEAD ]; then curl -s -i -I -m 60 "http://127.0.0.1:$mgmt$2" || true; else curl -s -i -m 60 -X "$1" "http://127.0.0.1:$mgmt$2" || true; fi; }
rec() { printf '@@ %s %s %s\n' "$1" "$2" "$3" >> $out; s=$(date +%s); raw "$2" "$3" >> $out; printf '\n@@ took %s\n' "$(( $(date +%s) - s ))" >> $out; }
rec "up (warm-up)" GET /health/ready
for p in /health/ready /health /health/live /health/started; do rec up GET $p; done
rec up HEAD /health/ready
docker stop "$n" >/dev/null
for p in /health/ready /health/ready /health /health/live /health/started; do rec stopped GET $p; done
rec stopped HEAD /health/ready
docker start "$n" >/dev/null
for i in $(seq 1 60); do sq "SELECT 1" >/dev/null && break; sleep 2; done
for i in 1 2 3 4 5; do rec "started again" GET /health/ready; sleep 2; done
rec "started again" GET /health
docker logs "$o" > oracle-$vendor.log 2>&1

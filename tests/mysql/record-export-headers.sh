#!/bin/sh
# Records the `--  Against: ` line of the manual-migration SQL export (tests/mysql/manual-*.golden.sql) that the oracle
# (26.5.3) writes for several db-url shapes. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated.
# Usage: record-export-headers.sh <mariadb|mysql> <out.jsonl>; reads serverinfo-shapes-<vendor>.txt, restores
# old-26.2.5-<vendor>.sql into the database for every case. One JSON object per case: {name, port, query, against}.
set -eu
vendor=$1; out=$2
here=$(cd "$(dirname "$0")" && pwd)
KC=quay.io/keycloak/keycloak:26.5.3
if [ "$vendor" = mariadb ]; then img=mirror.gcr.io/mariadb:11.8; p=MARIADB; cli=mariadb; else img=mirror.gcr.io/mysql:8.4; p=MYSQL; cli=mysql; fi
srv() {
  docker rm -f -v "$1" >/dev/null 2>&1 || true
  docker run -d --name "$1" -p "$2:3306" -e ${p}_ROOT_PASSWORD=root "$img" >/dev/null
  for i in $(seq 1 90); do docker exec "$1" $cli -uroot -proot -h127.0.0.1 -e "SELECT 1" >/dev/null 2>&1 && break; sleep 2; done
  docker exec "$1" $cli -uroot -proot -h127.0.0.1 -e "CREATE USER 'test'@'%' IDENTIFIED BY 'test'; CREATE DATABASE kc1346; GRANT ALL ON kc1346.* TO 'test'@'%'"
}
srv kc1346-a 3306; srv kc1346-b 3308
: > "$out"
while read -r name port query; do
  [ -n "$name" ] || continue
  [ "$query" = "-" ] && query=""
  hp=""; [ "$port" = default ] || hp=":$port"
  url="jdbc:$vendor://127.0.0.1$hp/kc1346$query"
  for c in kc1346-a kc1346-b; do
    docker exec "$c" $cli -uroot -proot -h127.0.0.1 -e "DROP DATABASE kc1346; CREATE DATABASE kc1346; GRANT ALL ON kc1346.* TO 'test'@'%'"
    docker exec -i "$c" $cli -uroot -proot -h127.0.0.1 kc1346 < "$here/old-26.2.5-$vendor.sql"
  done
  rm -f /tmp/kc1346-export.sql
  docker run --rm --name kc1346-oracle --network host -v /tmp:/tmp -e KC_DB=$vendor -e KC_DB_URL="$url" -e KC_DB_USERNAME=test -e KC_DB_PASSWORD=test \
    "$KC" start-dev --db=$vendor --http-port=8081 --spi-connections-jpa-quarkus-migration-strategy=manual \
    --spi-connections-jpa-quarkus-migration-export=/tmp/kc1346-export.sql > "$out.$name.log" 2>&1 || true
  against=$(grep -m1 -- '--  Against: ' /tmp/kc1346-export.sql 2>/dev/null | sed 's/^--  Against: //' || true)
  jq -nc --arg name "$name" --arg port "$port" --arg query "$query" --arg against "$against" '{name:$name,port:$port,query:$query,against:$against}' >> "$out"
done < "$here/serverinfo-shapes-$vendor.txt"
docker rm -f -v kc1346-a kc1346-b >/dev/null

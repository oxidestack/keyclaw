#!/bin/sh
# Records what the oracle (26.5.3, start-dev) answers for connectionsJpa's operationalInfo in GET /admin/serverinfo
# for URL shapes beyond tests/mysql/record-serverinfo.sh: non-default ports, other URL parameters and
# their order, parameter case, the port omitted. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated.
# Usage: record-serverinfo-shapes.sh <mariadb|mysql> <out.jsonl>. Needs docker, jq, curl.
# Each case is one line of `shapes-<vendor>.txt`: `<name> <host-port-or-default> <query>`; the URL is
# jdbc:<vendor>://127.0.0.1[:<port>]/<db><query>. The servers listen on host ports 3306 and 3308 (the "non-default").
# Writes one JSON object per case: {"name", "port", "query", "operationalInfo"}. Removes the containers it starts.
set -eu
vendor=$1; out=$2
here=$(cd "$(dirname "$0")" && pwd)
KC=quay.io/keycloak/keycloak:26.5.3
if [ "$vendor" = mariadb ]; then img=mirror.gcr.io/mariadb:11.8; p=MARIADB; cli=mariadb; else img=mirror.gcr.io/mysql:8.4; p=MYSQL; cli=mysql; fi
srv() { # name port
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
  # fresh schema for every case
  for c in kc1346-a kc1346-b; do docker exec "$c" $cli -uroot -proot -h127.0.0.1 -e "DROP DATABASE kc1346; CREATE DATABASE kc1346; GRANT ALL ON kc1346.* TO 'test'@'%'"; done
  o=kc1346-oracle
  docker rm -f -v "$o" >/dev/null 2>&1 || true
  docker run -d --name "$o" --network host -e KC_DB=$vendor -e KC_DB_URL="$url" -e KC_DB_USERNAME=test -e KC_DB_PASSWORD=test \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$KC" start-dev --db=$vendor --http-port=8081 >/dev/null
  for i in $(seq 1 150); do docker logs "$o" 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' "$o")" = true ] || break; sleep 3; done
  T=$(curl -s -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password http://127.0.0.1:8081/realms/master/protocol/openid-connect/token | jq -r .access_token)
  info=$(curl -s -H "Authorization: Bearer $T" http://127.0.0.1:8081/admin/serverinfo | jq -c '.providers.connectionsJpa.providers.quarkus.operationalInfo')
  [ "$info" != null ] || info='{"failed":true}'
  jq -nc --arg name "$name" --arg port "$port" --arg query "$query" --argjson info "$info" '{name:$name,port:$port,query:$query,info:$info}' >> "$out"
  docker logs "$o" > "$out.$name.log" 2>&1
  docker rm -f -v "$o" >/dev/null
done < "$here/serverinfo-shapes-$vendor.txt"
docker rm -f -v kc1346-a kc1346-b >/dev/null

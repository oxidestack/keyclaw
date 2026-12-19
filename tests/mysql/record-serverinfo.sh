#!/bin/sh
# Records what the oracle (26.5.3, start-dev) answers for GET /admin/serverinfo on MariaDB 11.8 and MySQL 8.4
# . RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated. Needs docker.
# Writes serverinfo-<vendor>.json (the whole answer) and server-version-<vendor>.txt (VERSION(), @@version_comment) to
# the current directory. Cleanup: removes the containers it starts.
set -eu
KC=quay.io/keycloak/keycloak:26.5.3
for vendor in mariadb mysql; do
  n=kc1254-$vendor
  o=kc1254-oracle-$vendor
  docker rm -f -v "$n" "$o" >/dev/null 2>&1 || true
  if [ "$vendor" = mariadb ]; then
    img=mirror.gcr.io/mariadb:11.8; p=MARIADB; cli=mariadb
  else
    img=mirror.gcr.io/mysql:8.4; p=MYSQL; cli=mysql
  fi
  docker run -d --name "$n" -e ${p}_ROOT_PASSWORD=root -e ${p}_DATABASE=oracle1254 -e ${p}_USER=test -e ${p}_PASSWORD=test "$img" >/dev/null
  sq() { docker exec "$n" $cli -uroot -proot -h127.0.0.1 -N -B "$@"; }
  for i in $(seq 1 60); do sq -e "SELECT 1" >/dev/null 2>&1 && break; sleep 3; done
  docker run -d --name "$o" --network container:"$n" -e KC_DB=$vendor \
    -e KC_DB_URL="jdbc:$vendor://localhost:3306/oracle1254" -e KC_DB_USERNAME=test -e KC_DB_PASSWORD=test \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    "$KC" start-dev --db=$vendor --http-port=8081 >/dev/null
  for i in $(seq 1 150); do docker logs "$o" 2>&1 | grep -q "Listening on" && break; [ "$(docker inspect -f '{{.State.Running}}' "$o")" = true ] || break; sleep 3; done
  sq -e "SELECT VERSION(); SELECT @@version_comment" > server-version-$vendor.txt
  T=$(docker run --rm --network container:"$n" curlimages/curl:8.10.1 -s -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password http://127.0.0.1:8081/realms/master/protocol/openid-connect/token | jq -r .access_token)
  docker run --rm --network container:"$n" curlimages/curl:8.10.1 -s -H "Authorization: Bearer $T" http://127.0.0.1:8081/admin/serverinfo > serverinfo-$vendor.json
  docker logs "$o" > oracle-start-$vendor.log 2>&1
  docker rm -f -v "$o" "$n" >/dev/null
done

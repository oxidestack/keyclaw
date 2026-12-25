#!/bin/sh
# Records the order Keycloak 26.5.3 lists realms in (GET /admin/realms) on MariaDB 11.8 or MySQL 8.4: realms created
# in an order that crosses their names, so the answer shows which index the database scans
# (`select realm.id from RealmEntity realm` has no ORDER BY): IDX_REALM_MASTER_ADM_CLI, the answer is in the order
# of the realms' MASTER_ADMIN_CLIENT. Usage: record-realm-order.sh mariadb|mysql
# Native arm64 or amd64 host only (never emulated). Needs docker, curl, jq. Writes realm-order-<vendor>.raw.json to the
# current directory (the golden realm-order-<vendor>.golden.json is its `names` array). Removes its containers.
set -eu
vendor=$1
case $vendor in
  mariadb) img=${MARIADB_IMAGE:-mariadb:11.8}; rootenv=MARIADB_ROOT_PASSWORD; cli=mariadb ;;
  mysql) img=${MYSQL_IMAGE:-mysql:8.4}; rootenv=MYSQL_ROOT_PASSWORD; cli=mysql ;;
  *) echo "mariadb or mysql" >&2; exit 2 ;;
esac
KC=quay.io/keycloak/keycloak:26.5.3
port=${DB_PORT:-33098}; http=${HTTP_PORT:-8083}
n=kc-realmorder-$vendor; o=kc-realmorder-oracle-$vendor
cleanup() { docker rm -f -v "$o" "$n" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker run -d --name "$n" -p 127.0.0.1:$port:3306 -e $rootenv=root "$img" >/dev/null
sq() { docker exec "$n" $cli -uroot -proot -e "$@" 2>/dev/null; }
for i in $(seq 1 60); do sq "SELECT 1" >/dev/null && break; sleep 3; done
sq "CREATE DATABASE oracle"
docker run -d --name "$o" -p 127.0.0.1:$http:8081 \
  -e KC_DB=$vendor -e KC_DB_URL="jdbc:$vendor://host.docker.internal:$port/oracle" \
  -e KC_DB_USERNAME=root -e KC_DB_PASSWORD=root -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  "$KC" start-dev --db=$vendor --http-port=8081 >/dev/null
for i in $(seq 1 200); do docker logs "$o" 2>&1 | grep -q "Listening on" && break; sleep 3; done
docker logs "$o" 2>&1 | grep -q "Listening on"
base=http://127.0.0.1:$http
tok=$(curl -s -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password \
  $base/realms/master/protocol/openid-connect/token | jq -r .access_token)
for name in realm-c Realm-B realm-a Zeta alpha; do
  curl -s -o /dev/null -w "%{http_code} $name\n" -X POST -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' \
    -d "{\"realm\":\"$name\",\"enabled\":true}" $base/admin/realms
done
names=$(curl -s -H "Authorization: Bearer $tok" $base/admin/realms | jq -c '[.[].realm]')
by_client=$(sq "SELECT NAME FROM oracle.REALM ORDER BY MASTER_ADMIN_CLIENT" | tail -n +2 | jq -R . | jq -sc .)
key=$(sq "EXPLAIN SELECT ID FROM oracle.REALM" | awk -F'\t' 'NR==1{for(i=1;i<=NF;i++)if($i=="key")c=i} NR==2{print $c}')
jq -n --argjson names "$names" --argjson by_client "$by_client" --arg key "$key" \
  '{index: $key, names: $names, by_master_admin_client: $by_client, matches: ($names == $by_client)}' > realm-order-$vendor.raw.json
cat realm-order-$vendor.raw.json

#!/bin/bash
# record-upgrade-component.sh <mariadb|mysql> <outdir> [<version>]: for each tests/mysql/old-<ver>-<vendor>.sql fixture,
# run the oracle's update (quay.io/keycloak/keycloak:26.5.3, default strategy) on mariadb:11.8 / mysql:8.4 and write the
# user profile component rows it leaves to <outdir>/component-<ver>.txt (the `-- USER_PROFILE_COMPONENT` section of
# tests/mysql/upgrade-<ver>-<vendor>.golden.txt). Needs Docker; leaves nothing behind.
v=$1; out=$2; only=$3; mkdir -p "$out"
here=$(cd "$(dirname "$0")" && pwd)
net=keycloak-rs-1241-net; db=keycloak-rs-$v-1241; img_kc=keycloak-rs-oracle-$v-1241:26.5.3
if [ $v = mariadb ]; then img=mirror.gcr.io/mariadb:11.8; cl=mariadb; env="-e MARIADB_ROOT_PASSWORD=root"; else img=mirror.gcr.io/mysql:8.4; cl=mysql; env="-e MYSQL_ROOT_PASSWORD=root"; fi
cleanup() { docker rm -f -v $db kc-upd-$v-1241 >/dev/null 2>&1; }
trap cleanup EXIT
docker network inspect $net >/dev/null 2>&1 || docker network create $net >/dev/null
cleanup
d=$(mktemp -d); printf 'FROM quay.io/keycloak/keycloak:26.5.3\nRUN /opt/keycloak/bin/kc.sh build --db=%s\n' $v > $d/Dockerfile
docker build -q -t $img_kc $d >/dev/null || exit 1; rm -rf $d
docker run -d --name $db --network $net $env $img >/dev/null
root() { docker exec $db $cl -uroot -proot -h127.0.0.1 -N -B "$@" 2>/dev/null; }
until root -e "SELECT 1" >/dev/null; do sleep 2; done
for f in "$here"/old-*-$v.sql; do
  ver=$(basename "$f" .sql); ver=${ver#old-}; ver=${ver%-$v}
  [ -z "$only" ] || [ "$only" = "$ver" ] || continue
  root -e "DROP DATABASE IF EXISTS kc; CREATE DATABASE kc; CREATE USER IF NOT EXISTS 'kc'@'%' IDENTIFIED BY 'kc'; GRANT ALL ON kc.* TO 'kc'@'%'"
  docker exec -i $db $cl -uroot -proot kc < "$f" || exit 1
  docker rm -f -v kc-upd-$v-1241 >/dev/null 2>&1
  docker run -d --name kc-upd-$v-1241 --network $net $img_kc start --optimized --http-enabled=true --hostname-strict=false \
    --db-url=jdbc:$v://$db:3306/kc --db-username=kc --db-password=kc >/dev/null
  for i in $(seq 1 300); do
    docker logs kc-upd-$v-1241 2>&1 | grep -qE "started in|Failed to start|failed to start" && break
    [ "$(docker inspect -f '{{.State.Running}}' kc-upd-$v-1241)" = true ] || break
    sleep 2
  done
  docker logs kc-upd-$v-1241 > "$out/update-$ver.log" 2>&1
  docker rm -f -v kc-upd-$v-1241 >/dev/null
  root kc -e "SELECT IFNULL(NAME,'NULL'),PROVIDER_ID,IFNULL(SUB_TYPE,'NULL') FROM COMPONENT WHERE PROVIDER_TYPE = 'org.keycloak.userprofile.UserProfileProvider' ORDER BY REALM_ID,ID" > "$out/component-$ver.txt"
  # the 24.0.0 migrator's own row is the 23.x case; report the whole COMPONENT NAME column too
  root kc -e "SELECT IFNULL(NAME,'NULL'),PROVIDER_TYPE,COUNT(*) FROM COMPONENT GROUP BY 1,2 ORDER BY 1,2" > "$out/names-$ver.txt"
done

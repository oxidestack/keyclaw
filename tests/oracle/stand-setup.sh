#!/bin/sh
# Prepares the Oracle stand for tests/oracle_tokens.rs. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never
# emulated. Installs docker.io when missing, pulls the images, starts Oracle Database Free (container kc1325-oracledb,
# 127.0.0.1:1521, system / Kc_Passw0rd1, service FREEPDB1) and fetches ojdbc17 and orai18n from Maven Central into
# ~/kc1325-providers (never into the repository; mounted into the oracle's providers/ by the test). The test starts and
# stops the oracle (quay.io/keycloak/keycloak:26.5.3) itself, over ssh. Cleanup: `docker rm -f -v kc1325-oracledb`, or destroy
# the stand.
set -eu
DB_IMG=${DB_IMG:-gvenzl/oracle-free:23-slim}
KC=quay.io/keycloak/keycloak:26.5.3
MVN=https://repo1.maven.org/maven2/com/oracle/database
V=23.26.4.0.0
PW='Kc_Passw0rd1'
n=kc1325-oracledb
command -v docker >/dev/null 2>&1 || { sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io curl; }
sudo systemctl enable --now docker >/dev/null 2>&1 || true
sudo usermod -aG docker "$(id -un)" || true # the test's ssh sessions run docker without sudo
[ "$(uname -m)" = x86_64 ] || { echo "not an amd64 host" >&2; exit 1; }
prov=$HOME/kc1325-providers
mkdir -p "$prov"
for a in jdbc/ojdbc17 nls/orai18n; do b=$(basename "$a"); curl -fsS -o "$prov/$b.jar" "$MVN/$a/$V/$b-$V.jar"; done
chmod 755 "$prov"; chmod 644 "$prov"/*.jar
sudo docker pull -q "$DB_IMG" >/dev/null
sudo docker pull -q "$KC" >/dev/null
sudo docker rm -f -v "$n" >/dev/null 2>&1 || true
sudo docker run -d --name "$n" --network host -e ORACLE_PASSWORD="$PW" "$DB_IMG" >/dev/null
for i in $(seq 1 120); do sudo docker logs "$n" 2>&1 | grep -q "DATABASE IS READY TO USE" && break; sleep 5; done
sudo docker logs "$n" 2>&1 | grep -c "DATABASE IS READY TO USE"

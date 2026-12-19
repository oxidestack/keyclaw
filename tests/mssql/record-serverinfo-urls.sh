#!/bin/sh
# Records the oracle's (26.5.3, db=mssql) serverinfo `connectionsJpa.operationalInfo.databaseUrl` for several URL
# shapes. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated. Needs docker, python3, jq.
# Writes serverinfo-urls.json to the current directory: {shape: {"url": configured, "status": "ok"|"no-start", "info": operationalInfo}}.
# A shape whose oracle does not start has no databaseUrl to record (the failure is `no-start`, its log in log-<shape>.txt).
# `instance` runs a SQL Server Browser stand-in (UDP 1434, SSRP answer for SQLEXPRESS -> 1433), as the real one would.
# Cleanup: removes every container and the responder.
set -u
SQL_IMG=mcr.microsoft.com/mssql/server:2022-latest
KC=quay.io/keycloak/keycloak:26.5.3
PW='Kc_Passw0rd!x'
n=kc1343-mssql
HP=28090
docker rm -f -v "$n" kc1343-oracle >/dev/null 2>&1 || true
docker run -d --name "$n" -p 127.0.0.1:1433:1433 -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$PW" "$SQL_IMG" >/dev/null
sq() { docker exec "$n" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$PW" -h -1 -W -b "$@"; }
for i in $(seq 1 60); do sq -Q "SELECT 1" >/dev/null 2>&1 && break; sleep 3; done
cat > browser.py <<'P'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 1434))
body = b"ServerName;kc1343;InstanceName;SQLEXPRESS;IsClustered;No;Version;16.0.4325.4;tcp;1433;;"
while True:
    _, a = s.recvfrom(1024)
    s.sendto(b"\x05" + len(body).to_bytes(2, "little") + body, a)
P
python3 browser.py & BROWSER=$!
echo '{}' > serverinfo-urls.json
# shape|KC_DB_URL (or "-")|KC_DB_URL_PROPERTIES|extra env var
while IFS='|' read -r shape url props user; do
  [ -z "$shape" ] && continue
  db=kc1343_$shape
  sq -Q "CREATE DATABASE $db"
  docker rm -f -v kc1343-oracle >/dev/null 2>&1
  if [ "$url" = "-" ]; then
    set -- -e KC_DB_URL_HOST=localhost -e KC_DB_URL_PORT=1433 -e KC_DB_URL_DATABASE=$db -e KC_DB_URL_PROPERTIES="$props"
    configured="host=localhost port=1433 database=$db properties=$props"
  else
    url=$(printf %s "$url" | sed "s/@DB@/$db/")
    set -- -e KC_DB_URL="$url"; configured="$url"
  fi
  docker run -d --name kc1343-oracle --network host -e KC_DB=mssql "$@" -e KC_DB_USERNAME="${user:-sa}" -e KC_DB_PASSWORD="$PW" \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$KC" start-dev --db=mssql --http-port=$HP >/dev/null
  status=no-start
  for i in $(seq 1 150); do
    docker logs kc1343-oracle 2>&1 | grep -q "Listening on" && { status=ok; break; }
    [ "$(docker inspect -f '{{.State.Running}}' kc1343-oracle)" = true ] || break; sleep 3
  done
  info=null
  if [ $status = ok ]; then
    T=$(curl -s -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password http://127.0.0.1:$HP/realms/master/protocol/openid-connect/token | jq -r .access_token)
    info=$(curl -s -H "Authorization: Bearer $T" http://127.0.0.1:$HP/admin/serverinfo | jq -c '.providers.connectionsJpa.providers.quarkus.operationalInfo')
  fi
  docker logs kc1343-oracle > log-$shape.txt 2>&1
  docker rm -f -v kc1343-oracle >/dev/null
  jq --arg s "$shape" --arg c "$configured" --arg st $status --argjson i "$info" '.[$s]={configured:$c,status:$st,info:$i}' serverinfo-urls.json > t.json && mv t.json serverinfo-urls.json
done <<'S'
base|jdbc:sqlserver://localhost:1433;databaseName=@DB@;encrypt=false||
defaultencrypt|jdbc:sqlserver://localhost:1433;databaseName=@DB@||
trust|jdbc:sqlserver://localhost:1433;databaseName=@DB@;trustServerCertificate=true||
trustplain|jdbc:sqlserver://localhost:1433;databaseName=@DB@;encrypt=false;trustServerCertificate=true||
noport|jdbc:sqlserver://localhost;databaseName=@DB@;encrypt=false||
properties|-|;encrypt=false;applicationName=kc;loginTimeout=7|
instance|jdbc:sqlserver://localhost\SQLEXPRESS;databaseName=@DB@;encrypt=false||
credentials|jdbc:sqlserver://localhost:1433;databaseName=@DB@;encrypt=false;user=sa;password=Kc_Passw0rd!x||sa
S
kill $BROWSER
docker rm -f -v "$n" >/dev/null

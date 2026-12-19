#!/usr/bin/env bash
# Swap-drill databases: a copy of a dev Keycloak database and of the service database beside it,
# restored into a throwaway PostgreSQL, checked, and opened by the real 26.5.3 oracle with `start`.
#
#   tools/drill/drill.sh dump            pg_dump both dev databases (needs a route to the source host) into $DRILL_HOME/dev-<date>/
#   tools/drill/drill.sh restore <dir>   load <dir>/keycloak.dump and <dir>/service.dump into keycloak-rs-drill-db
#   tools/drill/drill.sh verify          record the database facts, start the oracle on it, log in as administrator
#   tools/drill/drill.sh selftest        the whole restore/verify path on a synthetic oracle-made dump
#   tools/drill/drill.sh down            remove the drill containers and network (the dumps stay)
#
# Dumps hold password hashes and credentials: they live under $DRILL_HOME, outside every repository, and this script
# refuses a $DRILL_HOME inside a git work tree. Nothing it prints is a secret except what the databases contain, and
# it prints no column but counts, names and algorithms.
#
# The dump runs pg_dump in a throwaway postgres:18.1-alpine container, so no database client is needed on the host and
# the output does not land in a repository. The source (host, user, database names) is set by DRILL_SOURCE_HOST,
# DRILL_SOURCE_USER, DRILL_SERVICE_DB and DRILL_KC_DB; its password is DRILL_SOURCE_PASSWORD, which is never written
# anywhere.
set -euo pipefail

DRILL_HOME=${KEYCLOAK_RS_DRILL_HOME:-$HOME/.local/share/keycloak-rs-drill}
SOURCE_HOST=${DRILL_SOURCE_HOST:-}
SOURCE_USER=${DRILL_SOURCE_USER:-appuser}
PG_IMAGE=postgres:18.1-alpine
ORACLE_IMAGE=quay.io/keycloak/keycloak:26.5.3
NET=keycloak-rs-drill
DB=keycloak-rs-drill-db
ORACLE=keycloak-rs-drill-oracle
# The drill database's own throwaway login, not the dev one. Owner name as on the dev server, so pg_restore without
# --no-owner (as `make db_import` runs it) recreates the same ownership.
DB_USER=$SOURCE_USER
DB_PASSWORD=drill
KC_DB_NAME=${DRILL_KC_DB:-keycloak}
SERVICE_DB_NAME=${DRILL_SERVICE_DB:-servicedb}
READY_TIMEOUT=${KEYCLOAK_RS_DRILL_TIMEOUT:-600}

say() { printf '== %s\n' "$*" >&2; }
die() { printf 'drill: %s\n' "$*" >&2; exit 1; }

guard_home() {
    mkdir -p "$DRILL_HOME"
    chmod 700 "$DRILL_HOME"
    if git -C "$DRILL_HOME" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        die "$DRILL_HOME is inside a git work tree; dumps must stay outside every repository"
    fi
}

source_password() {
    [ -n "${DRILL_SOURCE_PASSWORD:-}" ] || die "set DRILL_SOURCE_PASSWORD (the source database's password)"
    printf '%s' "$DRILL_SOURCE_PASSWORD"
}

# The dev `administrator` password: KC_DRILL_ADMIN_PASSWORD.
admin_password() {
    if [ -n "${KC_DRILL_ADMIN_PASSWORD:-}" ]; then printf '%s' "$KC_DRILL_ADMIN_PASSWORD"; return; fi
    local pw=
    [ -n "$pw" ] || die "set KC_DRILL_ADMIN_PASSWORD (the dev master administrator's password)"
    printf '%s' "$pw"
}

# Resolve on the macOS host: the VPN's resolver serves the private zone to the host, not necessarily to the VM.
resolve_source() {
    local ip
    ip=$(dscacheutil -q host -a name "$SOURCE_HOST" 2>/dev/null | awk '/^ip_address:/ {print $2; exit}')
    [ -n "$ip" ] || ip=$(getent hosts "$SOURCE_HOST" 2>/dev/null | awk '{print $1; exit}' || true)
    [ -n "$ip" ] || die "$SOURCE_HOST does not resolve: set DRILL_SOURCE_HOST and make the host reachable (VPN) first"
    printf '%s' "$ip"
}

cmd_dump() {
    [ -n "$SOURCE_HOST" ] || die "set DRILL_SOURCE_HOST (the source database's host)"
    guard_home
    local ip out pw
    ip=$(resolve_source)
    pw=$(source_password)
    out="$DRILL_HOME/dev-$(date +%Y-%m-%d)"
    mkdir -p "$out"
    say "dumping from $SOURCE_HOST ($ip) into $out"
    PGPASSWORD="$pw" docker run --rm -i --name keycloak-rs-drill-dump --add-host "$SOURCE_HOST:$ip" -e PGPASSWORD \
        "$PG_IMAGE" pg_dump -h "$SOURCE_HOST" -Fc -U "$SOURCE_USER" "$SERVICE_DB_NAME" >"$out/service.dump.part"
    mv "$out/service.dump.part" "$out/service.dump"
    PGPASSWORD="$pw" docker run --rm -i --name keycloak-rs-drill-dump --add-host "$SOURCE_HOST:$ip" -e PGPASSWORD \
        "$PG_IMAGE" pg_dump -h "$SOURCE_HOST" -Fc -U "$SOURCE_USER" "$KC_DB_NAME" >"$out/keycloak.dump.part"
    mv "$out/keycloak.dump.part" "$out/keycloak.dump"
    chmod 600 "$out"/*.dump
    {
        echo "made: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "source: $SOURCE_HOST ($ip), databases $SERVICE_DB_NAME -> service.dump, $KC_DB_NAME -> keycloak.dump"
        echo "command: pg_dump -h $SOURCE_HOST -Fc -U $SOURCE_USER <db>"
        (cd "$out" && shasum -a 256 keycloak.dump service.dump && ls -l keycloak.dump service.dump)
    } >"$out/MANIFEST"
    cat "$out/MANIFEST"
}

psql_in() { # psql_in <database> <sql>: unaligned, one row per line
    docker exec -i "$DB" psql -X -v ON_ERROR_STOP=1 -U "$DB_USER" -d "$1" -At -F ' | ' -c "$2"
}

start_db() {
    docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
    docker rm -f -v "$DB" >/dev/null 2>&1 || true
    docker run -d --name "$DB" --network "$NET" -p 127.0.0.1::5432 \
        -e POSTGRES_USER="$DB_USER" -e POSTGRES_PASSWORD="$DB_PASSWORD" -e POSTGRES_DB=postgres "$PG_IMAGE" >/dev/null
    local i
    for i in $(seq 1 60); do
        # The image's init runs a temporary server first; wait for the final one on TCP.
        if docker exec "$DB" pg_isready -h 127.0.0.1 -U "$DB_USER" -d postgres >/dev/null 2>&1 \
            && docker exec "$DB" psql -X -h 127.0.0.1 -U "$DB_USER" -d postgres -c 'select 1' >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    die "$DB did not become ready"
}

cmd_restore() {
    local dir=${1:-}
    [ -n "$dir" ] || dir=$(ls -d "$DRILL_HOME"/dev-* 2>/dev/null | sort | tail -1 || true)
    [ -n "$dir" ] && [ -f "$dir/keycloak.dump" ] && [ -f "$dir/service.dump" ] \
        || die "usage: drill.sh restore <dir with keycloak.dump and service.dump> (none found under $DRILL_HOME)"
    say "restoring $dir into $DB"
    start_db
    psql_in postgres "CREATE DATABASE \"$SERVICE_DB_NAME\" WITH OWNER $DB_USER;" >/dev/null
    psql_in postgres "CREATE DATABASE $KC_DB_NAME WITH OWNER $DB_USER;" >/dev/null
    local rc=0
    docker exec -i "$DB" pg_restore --dbname="$SERVICE_DB_NAME" --username="$DB_USER" --no-password \
        <"$dir/service.dump" || rc=$?
    echo "pg_restore $SERVICE_DB_NAME exit: $rc"
    local rc2=0
    docker exec -i "$DB" pg_restore --dbname="$KC_DB_NAME" --username="$DB_USER" --no-password \
        <"$dir/keycloak.dump" || rc2=$?
    echo "pg_restore $KC_DB_NAME exit: $rc2"
    echo "drill database: $DB on $NET, host port $(docker port "$DB" 5432/tcp), user $DB_USER/$DB_PASSWORD"
    [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] || die "pg_restore reported errors (above); the data may still be usable"
}

facts() { # facts <label>: what the ticket records, nothing secret
    echo "--- $1: MIGRATION_MODEL (id | version | update_time)"
    psql_in "$KC_DB_NAME" "SELECT id, version, update_time FROM migration_model ORDER BY update_time, version;"
    echo "--- $1: DATABASECHANGELOG rows, last changeset"
    psql_in "$KC_DB_NAME" "SELECT count(*) FROM databasechangelog;"
    psql_in "$KC_DB_NAME" "SELECT id, author, filename FROM databasechangelog ORDER BY orderexecuted DESC LIMIT 1;"
    echo "--- $1: realms ($(psql_in "$KC_DB_NAME" "SELECT count(*) FROM realm;")): name | users"
    psql_in "$KC_DB_NAME" "SELECT r.name, count(u.id) FROM realm r LEFT JOIN user_entity u ON u.realm_id = r.id
        GROUP BY r.name ORDER BY r.name;"
    echo "--- $1: users total: $(psql_in "$KC_DB_NAME" "SELECT count(*) FROM user_entity;")"
    echo "--- $1: credentials (type | algorithm | count)"
    psql_in "$KC_DB_NAME" "SELECT type, credential_data::json->>'algorithm', count(*) FROM credential
        GROUP BY 1, 2 ORDER BY 1, 2;"
    echo "--- $1: DISTINCT credential_data::json->>'algorithm'"
    psql_in "$KC_DB_NAME" "SELECT DISTINCT credential_data::json->>'algorithm' FROM credential ORDER BY 1;"
    echo "--- $1: $SERVICE_DB_NAME tables: $(psql_in "$SERVICE_DB_NAME" \
        "SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema');")"
}

cmd_verify() {
    docker inspect "$DB" >/dev/null 2>&1 || die "$DB is not running: run drill.sh restore first"
    local pw
    pw=$(admin_password)
    facts "before the oracle"
    docker rm -f -v "$ORACLE" >/dev/null 2>&1 || true
    say "starting $ORACLE_IMAGE start on $DB/$KC_DB_NAME"
    docker run -d --name "$ORACLE" --network "$NET" -p 127.0.0.1::8080 -p 127.0.0.1::9000 "$ORACLE_IMAGE" start \
        --db=postgres --db-url-host="$DB" --db-url-database="$KC_DB_NAME" \
        --db-username="$DB_USER" --db-password="$DB_PASSWORD" \
        --http-enabled=true --hostname-strict=false --health-enabled=true >/dev/null
    local http mgmt code="" i
    http=$(docker port "$ORACLE" 8080/tcp | head -1)
    mgmt=$(docker port "$ORACLE" 9000/tcp | head -1)
    for i in $(seq 1 "$READY_TIMEOUT"); do
        code=$(curl -s -o /dev/null -w '%{http_code}' "http://$mgmt/health/ready" || true)
        [ "$code" = 200 ] && break
        docker inspect -f '{{.State.Running}}' "$ORACLE" 2>/dev/null | grep -q true \
            || { docker logs --tail 60 "$ORACLE" >&2; die "the oracle exited"; }
        sleep 1
    done
    echo "--- oracle: GET /health/ready -> $code (after ${i}s)"
    [ "$code" = 200 ] || { docker logs --tail 60 "$ORACLE" >&2; die "the oracle never became ready"; }
    local login
    login=$(curl -s -o /dev/null -w '%{http_code}' "http://$http/realms/master/protocol/openid-connect/token" \
        --data-urlencode grant_type=password --data-urlencode client_id=admin-cli \
        --data-urlencode "username=${KC_DRILL_ADMIN_USER:-administrator}" --data-urlencode "password=$pw")
    echo "--- oracle: master password grant as ${KC_DRILL_ADMIN_USER:-administrator} (admin-cli) -> $login"
    facts "after the oracle's start"
    if [ -z "${KEEP_ORACLE:-}" ]; then docker rm -f -v "$ORACLE" >/dev/null; else echo "oracle kept: http://$http"; fi
    [ "$login" = 200 ] || die "the administrator login failed"
}

cmd_selftest() {
    guard_home
    local dir="$DRILL_HOME/selftest" pw
    pw=$(openssl rand -hex 12)
    mkdir -p "$dir"
    say "making a synthetic 26.5.3 database for the self-test"
    start_db
    psql_in postgres "CREATE DATABASE $KC_DB_NAME WITH OWNER $DB_USER;" >/dev/null
    psql_in postgres "CREATE DATABASE \"$SERVICE_DB_NAME\" WITH OWNER $DB_USER;" >/dev/null
    psql_in "$SERVICE_DB_NAME" "CREATE TABLE drill_probe (id int primary key); INSERT INTO drill_probe VALUES (1);" \
        >/dev/null
    docker rm -f -v "$ORACLE" >/dev/null 2>&1 || true
    docker run -d --name "$ORACLE" --network "$NET" -p 127.0.0.1::9000 \
        -e KC_BOOTSTRAP_ADMIN_USERNAME=administrator -e KC_BOOTSTRAP_ADMIN_PASSWORD="$pw" "$ORACLE_IMAGE" start \
        --db=postgres --db-url-host="$DB" --db-url-database="$KC_DB_NAME" \
        --db-username="$DB_USER" --db-password="$DB_PASSWORD" \
        --http-enabled=true --hostname-strict=false --health-enabled=true >/dev/null
    local mgmt i
    mgmt=$(docker port "$ORACLE" 9000/tcp | head -1)
    for i in $(seq 1 "$READY_TIMEOUT"); do
        [ "$(curl -s -o /dev/null -w '%{http_code}' "http://$mgmt/health/ready" || true)" = 200 ] && break
        sleep 1
    done
    docker rm -f -v "$ORACLE" >/dev/null
    docker exec "$DB" pg_dump -Fc -U "$DB_USER" "$KC_DB_NAME" >"$dir/keycloak.dump"
    docker exec "$DB" pg_dump -Fc -U "$DB_USER" "$SERVICE_DB_NAME" >"$dir/service.dump"
    chmod 600 "$dir"/*.dump
    cmd_restore "$dir"
    KC_DRILL_ADMIN_PASSWORD="$pw" cmd_verify
}

cmd_down() {
    docker rm -f -v "$ORACLE" "$DB" keycloak-rs-drill-dump >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    echo "removed $ORACLE, $DB, network $NET (dumps under $DRILL_HOME kept)"
}

case "${1:-}" in
    dump) cmd_dump ;;
    restore) shift; cmd_restore "${1:-}" ;;
    verify) cmd_verify ;;
    selftest) cmd_selftest ;;
    down) cmd_down ;;
    *) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac

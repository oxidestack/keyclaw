#!/usr/bin/env bash
# Every SQL Server suite, tests/mssql_*.rs, each against a real SQL Server 2022 and, where it compares, the oracle. A
# suite fails the run when cargo fails it or when it never reached its server (ci/lib/db-suites.sh).
#
# SQL Server has no arm64 image, so this runs on an amd64 machine with Docker and its buildx plugin (the LDAP sidecar's
# image), never emulated:
#
#   bash ci/mssql-suites.sh                                   from the repository root, as a user that may run `docker`
#   MSSQL_SUITES="mssql_swap mssql_tls" bash ci/mssql-suites.sh       only some of the suites
#
# The image is the tag of src/storage/mssql/golden/images.txt. The suites share one server on 127.0.0.1:1433, which
# mssql_readiness stops and starts, so it goes after the others; mssql_tls adds three servers with their own TLS settings
# (1434 to 1436) and mssql_failures uses the two tests/mssql/record-failures.py starts (11433, 11434). The oracle
# (`start-dev`, host network, `KC_DB=mssql`) is started by the suites themselves through `sh -c`, on
# MSSQL_SUITES_ORACLE_PORT (default 28090; its management port is that plus 1000). DB_SUITE_LOGS (default
# mssql-suites-logs) holds one log per suite and SUMMARY.
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/db-suites.sh
source ci/lib/db-suites.sh

SA='Kc_Passw0rd!x'
NAME=keyclaw-mssql-suites
PORT=${MSSQL_SUITES_ORACLE_PORT:-28090}
read -r IMAGE PINNED < <(awk '/mssql\/server/ {print $1, $2}' src/storage/mssql/golden/images.txt)
read -r -a SUITES <<< "${MSSQL_SUITES:-$(cd tests && printf '%s ' mssql_*.rs | sed 's/\.rs//g')}"

db_init mssql-suites
db_check_host 1433 1434 1435 1436 11433 11434 "$PORT" "$((PORT + 1000))"
db_require "the Docker buildx plugin, which builds the LDAP sidecar of mssql_ldap_no_import (Ubuntu: docker-buildx)" \
    docker buildx version
db_start

db_build "${SUITES[@]}"
db_image "$IMAGE"
db_image quay.io/keycloak/keycloak:26.5.3
db_image busybox:1.37.0
db_image "$(awk '/^FROM/ {print $2; exit}' tests/fixtures/ldap/Dockerfile)"
pulled=$(docker image inspect -f '{{index .RepoDigests 0}}' "$IMAGE")
[[ $pulled == "$PINNED" ]] ||
    echo "mssql-suites: the goldens were recorded against $PINNED; the tag $IMAGE is now $pulled" | tee -a "$DB_LOGS/SUMMARY"

# A server of the run's own: NAME PORT [docker run arguments].
server() {
    local name=$1 port=$2
    shift 2
    docker run -d --name "$name" -p "127.0.0.1:$port:1433" -e ACCEPT_EULA=Y -e "MSSQL_SA_PASSWORD=$SA" \
        -e MSSQL_MEMORY_LIMIT_MB=2048 "$@" "$IMAGE" > /dev/null
    wait_for "$name"
}
sql() { # NAME SQLCMD_ARGS...
    local name=$1
    shift
    docker exec "$name" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$SA" "$@"
}
wait_for() { # NAME
    local i
    for i in $(seq 1 90); do
        sql "$1" -Q 'SELECT 1' > /dev/null 2>&1 && return 0
        sleep 2
    done
    echo "mssql-suites: $1 did not start" >&2
    docker logs "$1" >&2
    exit 1
}
# The logins since the server started; reading it is one more.
logins() { # NAME
    sql "$1" -h -1 -W -Q "SET NOCOUNT ON; SELECT cntr_value FROM sys.dm_os_performance_counters WHERE counter_name = 'Logins/sec'" |
        tr -d ' \r' | head -1
}
main_logins() { logins "$NAME"; }
failure_logins() { logins kc1267-mssql; }

unset KEYCLOAK_RS_RECORD KEYCLOAK_RS_MSSQL_RECORD
export KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_MSSQL=1 KEYCLOAK_RS_MSSQL_PORT=1433
export KEYCLOAK_RS_MSSQL_ORACLE_SSH="sh -c" KEYCLOAK_RS_MSSQL_ORACLE_PORT="$PORT"
export KEYCLOAK_RS_MSSQL_STOP="docker stop $NAME" KEYCLOAK_RS_MSSQL_START="docker start $NAME"

# The suites that stop the shared server or need servers of their own go last, in this order.
own=(mssql_readiness mssql_tls mssql_failures)
server "$NAME" 1433 -v "$PWD/tests/mssql:/fixtures:ro"
for t in "${SUITES[@]}"; do
    [[ " ${own[*]} " == *" $t "* ]] || db_suite "$t" main_logins 1
done
if [[ " ${SUITES[*]} " == *" mssql_readiness "* ]]; then
    db_suite mssql_readiness main_logins 1
    wait_for "$NAME"
fi
if [[ " ${SUITES[*]} " == *" mssql_tls "* ]]; then
    certs=$DB_WORK/certs
    cp -r tests/mssql/tls "$certs"
    chmod -R a+rX "$certs"
    printf '[network]\nforceencryption = 1\n' > "$DB_WORK/fe.conf"
    printf '[network]\ntlscert = /certs/named.pem\ntlskey = /certs/named.key\n' > "$DB_WORK/named.conf"
    printf '[network]\ntlscert = /certs/local.pem\ntlskey = /certs/local.key\n' > "$DB_WORK/local.conf"
    chmod 644 "$DB_WORK"/*.conf
    server "$NAME-fe" 1434 -v "$DB_WORK/fe.conf:/var/opt/mssql/mssql.conf"
    server "$NAME-named" 1435 -v "$DB_WORK/named.conf:/var/opt/mssql/mssql.conf" -v "$certs:/certs:ro"
    server "$NAME-local" 1436 -v "$DB_WORK/local.conf:/var/opt/mssql/mssql.conf" -v "$certs:/certs:ro"
    KEYCLOAK_RS_MSSQL_FE_PORT=1434 KEYCLOAK_RS_MSSQL_NAMED_PORT=1435 KEYCLOAK_RS_MSSQL_LOCAL_PORT=1436 \
        db_suite mssql_tls main_logins 1
    docker rm -f -v "$NAME-fe" "$NAME-named" "$NAME-local" > /dev/null
fi
if [[ " ${SUITES[*]} " == *" mssql_failures "* ]]; then
    docker rm -f -v "$NAME" > /dev/null
    python3 tests/mssql/record-failures.py --servers "$DB_WORK/failures"
    wait_for kc1267-mssql
    wait_for kc1267-mssql-fe
    KEYCLOAK_RS_MSSQL_PORT=11433 KEYCLOAK_RS_MSSQL_FE_PORT=11434 db_suite mssql_failures failure_logins 1
fi
db_report

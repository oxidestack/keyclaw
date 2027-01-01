#!/usr/bin/env bash
# Every Oracle Database suite, tests/oracle_*.rs, each against a real Oracle Database Free and, where it compares, the
# oracle (the Keycloak server; tests/oracle.rs, its scenario replay, is not one of these). A suite fails the run when cargo
# fails it or when it never reached the database (ci/lib/db-suites.sh).
#
# It runs on an amd64 machine with Docker, never an emulated one:
#
#   bash ci/oracle-suites.sh                                  from the repository root, as a user that may run `docker`
#   ORACLE_SUITES="oracle_swap" bash ci/oracle-suites.sh      only some of the suites
#
# The database is the one tests/oracle/record-failures.py starts for --servers (127.0.0.1:11521, container
# kc1274-oracledb, which oracle_upgrade imports its fixtures into), with the TLS endpoints of tests/oracle/tls-setup.sh
# forwarded to 127.0.0.1:12484 to 12487 for oracle_failures. `ojdbc17` and `orai18n` for the oracle's `providers/` come
# from Maven Central into a temporary directory, never into the repository. The oracle (`start-dev`, host network,
# `KC_DB=oracle`) is started by the suites themselves through `sh -c`, on ORACLE_SUITES_ORACLE_PORT (default 28190; its
# management port is that plus 1000). DB_SUITE_LOGS (default oracle-suites-logs) holds one log per suite and SUMMARY.
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=ci/lib/db-suites.sh
source ci/lib/db-suites.sh

DB=kc1274-oracledb
PORT=${ORACLE_SUITES_ORACLE_PORT:-28190}
IMAGE=$(awk '/oracle-free/ {print $1}' src/storage/oracle/golden/images.txt)
SOCAT=alpine/socat
read -r -a SUITES <<< "${ORACLE_SUITES:-$(cd tests && printf '%s ' oracle_*.rs | sed 's/\.rs//g')}"

db_init oracle-suites
db_check_host 11521 12484 12485 12486 12487 "$PORT" "$((PORT + 1000))"
db_require "openssl, which makes the TLS endpoints of oracle_failures" openssl version
db_start

db_build "${SUITES[@]}"
db_image "$IMAGE"
db_image quay.io/keycloak/keycloak:26.5.3
db_image busybox:1.37.0
db_image "$SOCAT"

python3 tests/oracle/record-failures.py --servers "$DB_WORK/ora"
ready() { docker logs "$DB" 2>&1 | grep 'DATABASE IS READY TO USE' > /dev/null; }
ready || { echo "oracle-suites: Oracle Database did not start" >&2; docker logs "$DB" >&2; exit 1; }
sh tests/oracle/tls-setup.sh "$DB_WORK/tls"
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$DB")
for i in 0 1 2 3; do
    docker run -d --name "keyclaw-oracle-suites-fwd-$i" --network host "$SOCAT" \
        "TCP-LISTEN:$((12484 + i)),bind=127.0.0.1,fork,reuseaddr" "TCP:$ip:$((2484 + i))" > /dev/null
done

# The connections the listener has handed over since it started. Only clients from outside the container count, so reading
# it adds none and the database's own background sessions are not in it.
connections() {
    docker exec "$DB" lsnrctl services | awk '{ while (match($0, /established:[0-9]+/)) {
        n += substr($0, RSTART + 12, RLENGTH - 12); $0 = substr($0, RSTART + RLENGTH); seen = 1 } } END { if (seen) print n }'
}

unset KEYCLOAK_RS_ORACLE_RECORD KEYCLOAK_RS_RECORD
export KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_ORACLE=1 KEYCLOAK_RS_ORACLE_PORT=11521
export KEYCLOAK_RS_ORACLE_KC_SSH="sh -c" KEYCLOAK_RS_ORACLE_KC_PORT="$PORT"
export KEYCLOAK_RS_ORACLE_KC_PROVIDERS="$DB_WORK/ora/providers"
export KEYCLOAK_RS_ORACLE_TLS_PORT=12484 KEYCLOAK_RS_ORACLE_TLS_DIR="$DB_WORK/tls"
export KEYCLOAK_RS_ORACLE_STOP="docker stop $DB" KEYCLOAK_RS_ORACLE_START="docker start $DB"

# oracle_readiness stops and starts the database, which drops the TLS endpoints, so it goes last.
for t in "${SUITES[@]}"; do
    [[ $t == oracle_readiness ]] || db_suite "$t" connections 0
done
if [[ " ${SUITES[*]} " == *" oracle_readiness "* ]]; then
    db_suite oracle_readiness connections 0
fi
db_report

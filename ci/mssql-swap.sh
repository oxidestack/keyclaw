#!/usr/bin/env bash
# The swap flows on SQL Server: tests/mssql_swap.rs (every tests/swap flow, both directions: the oracle writes and
# keyclaw reads, keyclaw writes and the oracle reads, on one throwaway database), the two probes the PostgreSQL `make swap` also runs
# (tests/mssql_partial_import.rs: partialImport store errors; tests/mssql_ldap_no_import.rs: a non-imported LDAP user's
# rows, with the LDAP sidecar on the stand), then tests/mssql_tokens.rs and tests/mssql_admin.rs, whose swap tests share the harness.
#
# SQL Server has no arm64 image, so this runs on an amd64 machine with Docker (a dc-pool `ixc-msk` stand, a CI amd64
# runner), never emulated on a Mac:
#
#   bash ci/mssql-swap.sh                 from the repository root, as a user that may run `docker`
#   MSSQL_SWAP_TARGETS="mssql_swap" bash ci/mssql-swap.sh     only some of the suites
#
# SQL Server 2022 (the image of src/storage/mssql/golden/images.txt) listens on 127.0.0.1:1433; the oracle
# (`start-dev`, host network, `KC_DB=mssql`) is started by the suites themselves through `sh -c`, which is why they run
# on the same machine. The SQL Server container is removed at exit. MSSQL_SWAP_ORACLE_PORT (default 28090) is the oracle's
# HTTP port; its management port is that plus 1000.
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME=keyclaw-mssql-swap
IMAGE=$(awk '/mssql\/server/ {print $1}' src/storage/mssql/golden/images.txt)
PORT=${MSSQL_SWAP_ORACLE_PORT:-28090}
TARGETS=${MSSQL_SWAP_TARGETS:-"mssql_swap mssql_partial_import mssql_ldap_no_import mssql_tokens mssql_admin"}

if [[ $(uname -m) != x86_64 ]]; then
    echo "mssql-swap: SQL Server images are amd64-only; run this on an amd64 machine" >&2
    exit 2
fi

cleanup() {
    docker rm -f -v "$NAME" >/dev/null 2>&1 || true
    docker rm -f -v kc1299-oracle >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker run -d --name "$NAME" -p 127.0.0.1:1433:1433 -e ACCEPT_EULA=Y -e 'MSSQL_SA_PASSWORD=Kc_Passw0rd!x' \
    -e MSSQL_MEMORY_LIMIT_MB=2048 "$IMAGE" >/dev/null
ready() {
    docker exec "$NAME" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P 'Kc_Passw0rd!x' -Q 'SELECT 1' >/dev/null 2>&1
}
for _ in $(seq 1 90); do
    if ready; then break; fi
    sleep 2
done
ready || { echo "mssql-swap: SQL Server did not start" >&2; docker logs "$NAME" >&2; exit 1; }

export KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_MSSQL=1 KEYCLOAK_RS_MSSQL_PORT=1433
export KEYCLOAK_RS_MSSQL_ORACLE_SSH="sh -c" KEYCLOAK_RS_MSSQL_ORACLE_PORT="$PORT"
args=()
for t in $TARGETS; do args+=(--test "$t"); done
echo "KEYCLOAK_RS_SWAP=1 cargo test --locked ${args[*]} -- --test-threads=1"
cargo test --locked --no-fail-fast "${args[@]}" -- --test-threads=1 --nocapture

#!/usr/bin/env bash
# The swap flows on Oracle Database: tests/oracle_swap.rs (every tests/swap flow, both directions: the oracle writes and
# keyclaw reads, keyclaw writes and the oracle reads, on one throwaway schema), then tests/oracle_tokens.rs and
# tests/oracle_admin.rs, whose swap tests share the harness.
#
# The suites run Oracle Database Free and the oracle on the machine they run on, so it is an amd64 machine with Docker
# and nothing on 127.0.0.1:1521, never an emulated one:
#
#   bash ci/oracle-swap.sh                 from the repository root, as a user that may run `docker`
#   ORACLE_SWAP_TARGETS="oracle_swap" bash ci/oracle-swap.sh     only some of the suites
#
# The database (the image of src/storage/oracle/golden/images.txt) listens on 127.0.0.1:1521; the oracle (`start-dev`,
# host network, `KC_DB=oracle`) is started by the suites themselves through `sh -c`. `ojdbc17` and `orai18n` for its
# `providers/` come from Maven Central into a temporary directory, never into the repository. The containers and the
# directory are removed at exit. ORACLE_SWAP_ORACLE_PORT (default 28090) is the oracle's HTTP port; its management
# port is that plus 1000.
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME=keyclaw-oracle-swap
IMAGE=$(awk '/oracle-free/ {print $1}' src/storage/oracle/golden/images.txt)
PORT=${ORACLE_SWAP_ORACLE_PORT:-28090}
TARGETS=${ORACLE_SWAP_TARGETS:-"oracle_swap oracle_tokens oracle_admin"}
DRIVER=23.26.4.0.0

if [[ $(uname -m) != x86_64 ]]; then
    echo "oracle-swap: run this on an amd64 machine" >&2
    exit 2
fi

providers=$(mktemp -d)
cleanup() {
    docker rm -f -v "$NAME" >/dev/null 2>&1 || true
    docker rm -f -v kc1326-oracle >/dev/null 2>&1 || true
}
trap 'cleanup; rm -rf "$providers"' EXIT
cleanup

for a in jdbc/ojdbc17 nls/orai18n; do
    jar=${a#*/}
    curl -fsS --retry 3 -o "$providers/$jar.jar" "https://repo1.maven.org/maven2/com/oracle/database/$a/$DRIVER/$jar-$DRIVER.jar"
done
chmod 755 "$providers"
chmod 644 "$providers"/*.jar

docker run -d --name "$NAME" -p 127.0.0.1:1521:1521 -e ORACLE_PASSWORD=Kc_Passw0rd1 "$IMAGE" >/dev/null
ready() {
    docker logs "$NAME" 2>&1 | grep 'DATABASE IS READY TO USE' >/dev/null
}
for _ in $(seq 1 180); do
    if ready; then break; fi
    sleep 5
done
ready || { echo "oracle-swap: Oracle Database did not start" >&2; docker logs "$NAME" >&2; exit 1; }

export KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_ORACLE=1 KEYCLOAK_RS_ORACLE_PORT=1521
export KEYCLOAK_RS_ORACLE_KC_SSH="sh -c" KEYCLOAK_RS_ORACLE_KC_PORT="$PORT"
export KEYCLOAK_RS_ORACLE_KC_PROVIDERS="$providers"
args=()
for t in $TARGETS; do args+=(--test "$t"); done
echo "KEYCLOAK_RS_SWAP=1 cargo test --locked ${args[*]} -- --test-threads=1"
cargo test --locked --no-fail-fast "${args[@]}" -- --test-threads=1 --nocapture

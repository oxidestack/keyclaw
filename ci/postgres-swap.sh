#!/usr/bin/env bash
# The `postgres-swap` CI job: tests/postgres_tokens.rs and tests/postgres_admin.rs with KEYCLOAK_RS_SWAP=1,
# their oracle comparisons. Each starts a throwaway PostgreSQL container on a docker network of its own, the oracle
# (quay.io/keycloak/keycloak:26.5.3, prebuilt for `db=postgres` as keycloak-rs-oracle-postgres:26.5.3) on that network,
# and keycloak-rs as a child process that reaches the database on its published 127.0.0.1 port; both servers get the
# same requests and the rows they leave are compared (tests/postgres_support). The `postgres` job runs the same targets
# without KEYCLOAK_RS_SWAP, where these tests return at once.
#
#   bash ci/postgres-swap.sh     from the repository root, on a runner with Docker (the GitHub-hosted ubuntu-24.04, no
#                                job container) or a workstation, Rust toolchain and submodules in place
#
# The job runs on the runner itself: `cargo test` and the containers it starts share one Docker daemon and one
# network namespace, so the published PostgreSQL port is reachable on 127.0.0.1. The VM is the job's alone and is
# discarded with it; the sweep at exit and the bound on the run stay as defence, so a hung or failed run names what it
# was doing and leaves nothing for a local run to inherit.
# - the suites' containers and networks (`keycloak-rs-pg-*`): the suites remove each when its test ends. A `docker`
#   wrapper first on PATH adds `--label keycloak-rs.run=$KEYCLOAK_RS_RUN_ID` to every `run`, `create` and
#   `network create`; the sweep at exit removes what a killed test left by that label.
# - the two images the suites build on first use (keycloak-rs-oracle-postgres:26.5.3 and its `-remote` variant) at
#   exit, unless POSTGRES_SWAP_KEEP_IMAGES=1 (a workstation run that reuses them).
#
# The suites' throwaway PostgreSQL containers keep their data directory in memory (KEYCLOAK_RS_PG_TMPFS=1, which
# tests/postgres_support reads): a database fsyncs every commit and the runner's disk is slow for that.
#
# POSTGRES_SWAP_THREADS (default 2: the runner has four vCPUs) caps the tests run at once: each runs one or two oracle
# JVMs beside its PostgreSQL. SWAP_LOG_DIR (default postgres-swap-logs) holds the run's log, for the job's artifact.
set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/bounded.sh"

BUILT_IMAGES=(keycloak-rs-oracle-postgres:26.5.3 keycloak-rs-oracle-postgres-remote:26.5.3)
TARGETS=(--test postgres_tokens --test postgres_admin)

# `bash ci/postgres-swap.sh docker <args>`: the `docker` the suites call in the test run. It labels what they
# create with this job's run id, logs each creation to $SWAP_LOG_DIR/docker-created.log (the recap counts them), and
# runs the real client ($REAL_DOCKER) with everything else unchanged.
if [[ ${1:-} = docker ]]; then
    shift
    label=(--label "keycloak-rs.run=$KEYCLOAK_RS_RUN_ID")
    case "${1:-} ${2:-}" in
        "run "* | "create "*) set -- "$1" "${label[@]}" "${@:2}" ;;
        "container run" | "container create" | "network create") set -- "$1" "$2" "${label[@]}" "${@:3}" ;;
        *) exec "$REAL_DOCKER" "$@" ;;
    esac
    echo "$*" >> "$SWAP_LOG_DIR/docker-created.log"
    exec "$REAL_DOCKER" "$@"
fi

# Containers first (a network with a container attached cannot go), then networks, then the built images.
sweep() {
    local ids image
    ids=$(docker ps -aq --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker rm -f -v $ids > /dev/null 2>&1 || true
    ids=$(docker network ls -q --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker network rm $ids > /dev/null 2>&1 || true
    if [[ ${POSTGRES_SWAP_KEEP_IMAGES:-} != 1 ]]; then
        for image in "${BUILT_IMAGES[@]}"; do
            docker image rm "$image" > /dev/null 2>&1 || true
        done
    fi
}

command -v docker > /dev/null || { echo "no docker client on PATH: this job needs the runner's Docker" >&2; exit 2; }
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'
export KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_PG_TMPFS=1
# One id for this run: the label every container and network the suites create carries, and the sweep's filter.
KEYCLOAK_RS_RUN_ID=${GITHUB_RUN_ID:-local}-${GITHUB_JOB:-swap}-$$
export KEYCLOAK_RS_RUN_ID
export SWAP_LOG_DIR=${SWAP_LOG_DIR:-$PWD/postgres-swap-logs}
mkdir -p "$SWAP_LOG_DIR"
: > "$SWAP_LOG_DIR/docker-created.log"
REAL_DOCKER=$(command -v docker)
shim=$(mktemp -d)
trap 'rm -rf "$shim"; sweep' EXIT INT TERM
script=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
printf '#!/bin/sh\nexec bash %q docker "$@"\n' "$script" > "$shim/docker"
chmod +x "$shim/docker"
export REAL_DOCKER PATH=$shim:$PATH
cargo test --locked --no-run "${TARGETS[@]}"
threads=${POSTGRES_SWAP_THREADS:-2}
echo "KEYCLOAK_RS_SWAP=1 cargo test ${TARGETS[*]} -- --test-threads=$threads"
log=$SWAP_LOG_DIR/cargo-test.log
( cargo test --locked --no-fail-fast "${TARGETS[@]}" -- --test-threads="$threads" \
    && echo 0 > "$SWAP_LOG_DIR/cargo-test.exit" || echo $? > "$SWAP_LOG_DIR/cargo-test.exit" ) > >(tee "$log") 2>&1 &
suite=$!
ci_bound_start 4200
while kill -0 "$suite" 2> /dev/null; do
    if ci_bound_expired; then
        ci_bound_giveup "$suite" "$log"
        sweep
        exit 124
    fi
    sleep 5
done
wait "$suite" || true
sleep 1 # the log's tee drains
status=$(cat "$SWAP_LOG_DIR/cargo-test.exit" 2> /dev/null || echo 1)
created=$(wc -l < "$SWAP_LOG_DIR/docker-created.log" | tr -d ' ')
oracles=$(grep -c -- '--network keycloak-rs-pg-.* keycloak-rs-oracle-postgres' "$SWAP_LOG_DIR/docker-created.log" || true)
echo "== test recap (exit $status) =="
echo "postgres-swap: $created containers and networks created by the suites, $oracles oracle runs"
grep -E '^ *Running |^(test result|error: )|^failures:|panicked at' "$log" || true
grep -h -A40 'panicked at' "$log" | cut -c1-300 || true
# A passing run that started no oracle is not a pass: KEYCLOAK_RS_SWAP did not reach the tests.
[[ $oracles -gt 0 ]] || { echo "no oracle container was started: the swap tests did not run" >&2; status=1; }
sweep
exit "$status"

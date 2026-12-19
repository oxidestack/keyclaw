#!/usr/bin/env bash
# The `postgres-upgrade` CI job: tests/postgres_upgrade.rs with KEYCLOAK_RS_POSTGRES_UPGRADE=1. Each test
# starts a throwaway PostgreSQL container (postgres:18.1-alpine) on a docker network of its own, restores a fixture
# (tests/postgres/old-<version>.sql, a dump of what a real Keycloak 26.0.0 ... 26.5.2 created), starts keycloak-rs as a
# child process that reaches the database on its published 127.0.0.1 port, and compares the database it leaves with the
# golden the 26.5.3 oracle left (tests/postgres/upgrade-<version>.golden.txt). No oracle runs: the goldens are recorded.
# Without the variable the suite returns at once (the generic `test` job builds it and runs nothing).
#
#   bash ci/postgres-upgrade.sh  from the repository root, on a runner with Docker (the GitHub-hosted ubuntu-24.04) or a
#                                workstation, Rust toolchain and submodules in place
#
# The job runs on the runner itself, which is a GitHub-hosted ubuntu-24.04 with no job container: `cargo test` and the
# containers it starts share one Docker daemon and one network namespace, so a published port is reachable on 127.0.0.1.
# The VM is the job's alone and is discarded with it; the sweep at exit and the bound on the run (ci/lib/bounded.sh)
# stay as defence, so a hung or failed run names what it was doing and leaves nothing behind for a local run.
#
# Everything this starts is removed again:
# - the suite's containers and networks (`keycloak-rs-pg-*`): it removes each when its test ends. Their names carry the
#   test process's pid, which is not unique across jobs, so a `docker` wrapper first on PATH
#   that adds `--label keycloak-rs.run=$KEYCLOAK_RS_RUN_ID` to every `run`, `create` and `network create`; the sweep at
#   exit removes what a killed test left by that label, and never a concurrent job's.
# - the images: it builds none. postgres:18.1-alpine, which it pulls, stays; the sweep removes it when
#   POSTGRES_UPGRADE_RM_IMAGE=1 (a workstation run that pulled it).
#
# A passing run that skipped is not a pass: the suite returns at once, printing `ok`, when KEYCLOAK_RS_POSTGRES_UPGRADE
# did not reach it, so the job counts the passed tests and the PostgreSQL containers the suite started (every test
# starts one) and fails when there are none or fewer containers than passed tests. POSTGRES_UPGRADE_FILTER is a
# `cargo test` name filter for a local partial run (the counts then cover the matching tests only).
# POSTGRES_UPGRADE_THREADS (default 2) caps the tests run at once.
set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/bounded.sh"

PG_IMAGE=postgres:18.1-alpine
TARGETS=(--test postgres_upgrade)

# `bash ci/postgres-upgrade.sh docker <args>`: the `docker` the suite calls in the test run. It labels what it
# creates with this job's run id, logs each creation to $UPGRADE_LOG_DIR/docker-created.log (the recap counts them), and
# runs the real client ($REAL_DOCKER) with everything else unchanged.
if [[ ${1:-} = docker ]]; then
    shift
    label=(--label "keycloak-rs.run=$KEYCLOAK_RS_RUN_ID")
    case "${1:-} ${2:-}" in
        "run "* | "create "*) set -- "$1" "${label[@]}" "${@:2}" ;;
        "container run" | "container create" | "network create") set -- "$1" "$2" "${label[@]}" "${@:3}" ;;
        *) exec "$REAL_DOCKER" "$@" ;;
    esac
    echo "$*" >> "$UPGRADE_LOG_DIR/docker-created.log"
    exec "$REAL_DOCKER" "$@"
fi

# Containers first (a network with a container attached cannot go), then networks, then (a local run) the pulled image.
sweep() {
    local ids
    ids=$(docker ps -aq --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker rm -f -v $ids > /dev/null 2>&1 || true
    ids=$(docker network ls -q --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker network rm $ids > /dev/null 2>&1 || true
    if [[ ${POSTGRES_UPGRADE_RM_IMAGE:-} = 1 ]]; then
        docker image rm "$PG_IMAGE" > /dev/null 2>&1 || true
    fi
}

command -v docker > /dev/null || { echo "no docker client on PATH: this job needs the runner's Docker" >&2; exit 2; }
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'
export KEYCLOAK_RS_POSTGRES_UPGRADE=1
# One id for this run: the label every container and network the suite creates carries, and the sweep's filter.
KEYCLOAK_RS_RUN_ID=${GITHUB_RUN_ID:-local}-${GITHUB_JOB:-upgrade}-$$
export KEYCLOAK_RS_RUN_ID
# The workspace is mounted here at its path on the VM, not at the job's /workspace, so the cached .cargo is
# re-pointed at it (CARGO_HOME=$PWD/.cargo, as the job's env says for /workspace). A local run keeps its own.
[[ -n ${POSTGRES_UPGRADE_LOCAL:-} ]] || export CARGO_HOME=$PWD/.cargo
export UPGRADE_LOG_DIR=${UPGRADE_LOG_DIR:-$PWD/postgres-upgrade-logs}
mkdir -p "$UPGRADE_LOG_DIR"
: > "$UPGRADE_LOG_DIR/docker-created.log"
REAL_DOCKER=$(command -v docker)
shim=$(mktemp -d)
trap 'rm -rf "$shim"; sweep' EXIT INT TERM
script=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
printf '#!/bin/sh\nexec bash %q docker "$@"\n' "$script" > "$shim/docker"
chmod +x "$shim/docker"
export REAL_DOCKER PATH=$shim:$PATH
cargo test --locked --no-run "${TARGETS[@]}"
threads=${POSTGRES_UPGRADE_THREADS:-2}
filter=()
[[ -z ${POSTGRES_UPGRADE_FILTER:-} ]] || filter=("$POSTGRES_UPGRADE_FILTER")
echo "KEYCLOAK_RS_POSTGRES_UPGRADE=1 cargo test ${TARGETS[*]} ${filter[*]:-} -- --test-threads=$threads"
log=$UPGRADE_LOG_DIR/cargo-test.log
( cargo test --locked --no-fail-fast "${TARGETS[@]}" -- ${filter[@]+"${filter[@]}"} --test-threads="$threads" \
    && echo 0 > "$UPGRADE_LOG_DIR/cargo-test.exit" || echo $? > "$UPGRADE_LOG_DIR/cargo-test.exit" ) > >(tee "$log") 2>&1 &
suite=$!
ci_bound_start 2700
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
status=$(cat "$UPGRADE_LOG_DIR/cargo-test.exit" 2> /dev/null || echo 1)
created=$(wc -l < "$UPGRADE_LOG_DIR/docker-created.log" | tr -d ' ')
dbs=$(grep -c -- "$PG_IMAGE" "$UPGRADE_LOG_DIR/docker-created.log" || true)
# Only this suite's own tests start a database: the unit tests of the shared tests/postgres_support module (`test
# postgres_support::...`, three of them, none of which starts a container here) are compiled into the binary too.
ran=$(grep -E '^test .* \.\.\. ok$' "$log" | grep -vc '^test postgres_support::' || true)
echo "== test recap (exit $status) =="
echo "postgres-upgrade: $created containers and networks created by the suite, $dbs database containers, $ran tests passed"
grep -E '^ *Running |^(test result|error: )|^failures:|panicked at' "$log" || true
grep -h -A40 'panicked at' "$log" | cut -c1-300 || true
# The suite returns at once, printing ok, when KEYCLOAK_RS_POSTGRES_UPGRADE did not reach it (or when it saw
# KEYCLOAK_RS_POSTGRES): a test that ran started a PostgreSQL container, so fewer containers than passed tests is a skip.
[[ $ran -gt 0 ]] || { echo "no test ran" >&2; status=1; }
[[ $dbs -ge $ran ]] || { echo "$ran tests passed but only $dbs database containers were started: the upgrade tests skipped" >&2; status=1; }
if grep -q '^skipped with KEYCLOAK_RS_POSTGRES set' "$log"; then
    echo "a test skipped itself: KEYCLOAK_RS_POSTGRES is set in the job" >&2
    status=1
fi
sweep
exit "$status"

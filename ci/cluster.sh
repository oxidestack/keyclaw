#!/usr/bin/env bash
# The `cluster` CI job: tests/cluster.rs with KEYCLOAK_RS_CLUSTER=1, the cluster harness
# (tests/cluster_support). Each test starts a throwaway PostgreSQL container (postgres:18.1-alpine) on a docker network
# of its own and one or two nodes: the oracle (quay.io/keycloak/keycloak:26.5.3, prebuilt with `build --db=postgres
# --health-enabled=true` as keycloak-rs-cluster-1656-oracle:26.5.3) on that network, or keycloak-rs as a child process
# that reaches the database on its published 127.0.0.1 port, or keyclaw as a member of the JGroups cluster, the same
# binary mounted into an ubuntu:24.04 container on that network. Two oracle nodes form a jdbc-ping cluster and the session
# flow across them is recorded in tests/cluster/*.golden.json; the other tests compare one node with it. Without the
# variable the suite returns at once (the generic `test` job builds it and runs nothing).
#
#   bash ci/cluster.sh           from the repository root, on a runner with Docker (the GitHub-hosted ubuntu-24.04) or a
#                                workstation, Rust toolchain and submodules in place
#
# The job runs on the runner itself, which is a GitHub-hosted ubuntu-24.04 with no job container: `cargo test` and the
# containers it starts share one Docker daemon and one network namespace, so a published port is reachable on 127.0.0.1.
# The VM is the job's alone and is discarded with it; the sweep at exit and the bound on the run (ci/lib/bounded.sh)
# stay as defence, so a hung or failed run names what it was doing and leaves nothing behind for a local run.
#
# Everything this starts is removed again:
# - the suite's containers and networks (`keycloak-rs-cluster-1656-*`): it removes each when its test ends. Their names
#   carry the test process's pid, which is not unique across jobs, so a `docker` wrapper first
#   on PATH that adds `--label keycloak-rs.run=$KEYCLOAK_RS_RUN_ID` to every `run`, `create` and `network create`; the
#   sweep at exit removes what a killed test left by that label, and never a concurrent job's.
# - the image the suite builds on first use (keycloak-rs-cluster-1656-oracle:26.5.3), at exit, with a plain `docker
#   image rm`. The base images it pulls (the oracle, postgres:18.1-alpine) stay.
#
# A passing run that skipped is not a pass: the suite returns at once, printing `skipped`, when KEYCLOAK_RS_CLUSTER did not
# reach it, so the job counts the passed tests and the database containers the suite started (every test starts one) and
# fails when there are none or fewer containers than passed tests. The tests run one at a time (the harness holds a lock):
# two oracle JVMs and a database are what the runner's memory carries. CLUSTER_FILTER is a `cargo test`
# name filter for a local partial run (the counts then cover the matching tests only).

set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/bounded.sh"

PG_IMAGE=postgres:18.1-alpine
BUILT_IMAGES=(keycloak-rs-cluster-1656-oracle:26.5.3)
TARGETS=(--test cluster)

# `bash ci/cluster.sh docker <args>`: the `docker` the suite calls in the test run. It labels what it
# creates with this job's run id, logs each creation to $CLUSTER_LOG_DIR/docker-created.log (the recap counts them), and
# runs the real client ($REAL_DOCKER) with everything else unchanged.
if [[ ${1:-} = docker ]]; then
    shift
    label=(--label "keycloak-rs.run=$KEYCLOAK_RS_RUN_ID")
    case "${1:-} ${2:-}" in
        "run "* | "create "*) set -- "$1" "${label[@]}" "${@:2}" ;;
        "container run" | "container create" | "network create") set -- "$1" "$2" "${label[@]}" "${@:3}" ;;
        *) exec "$REAL_DOCKER" "$@" ;;
    esac
    echo "$*" >> "$CLUSTER_LOG_DIR/docker-created.log"
    exec "$REAL_DOCKER" "$@"
fi

# Containers first (a network with a container attached cannot go), then networks, then the built image.
sweep() {
    local ids image
    ids=$(docker ps -aq --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker rm -f -v $ids > /dev/null 2>&1 || true
    ids=$(docker network ls -q --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker network rm $ids > /dev/null 2>&1 || true
    if [[ ${CLUSTER_KEEP_IMAGES:-} != 1 ]]; then
        for image in "${BUILT_IMAGES[@]}"; do
            docker image rm "$image" > /dev/null 2>&1 || true
        done
    fi
}

command -v docker > /dev/null || { echo "no docker client on PATH: this job needs the runner's Docker" >&2; exit 2; }
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'
export KEYCLOAK_RS_CLUSTER=1
# One id for this run: the label every container and network the suite creates carries, and the sweep's filter.
KEYCLOAK_RS_RUN_ID=${GITHUB_RUN_ID:-local}-${GITHUB_JOB:-cluster}-$$
export KEYCLOAK_RS_RUN_ID
export CLUSTER_LOG_DIR=${CLUSTER_LOG_DIR:-$PWD/cluster-logs}
mkdir -p "$CLUSTER_LOG_DIR"
: > "$CLUSTER_LOG_DIR/docker-created.log"
REAL_DOCKER=$(command -v docker)
shim=$(mktemp -d)
trap 'rm -rf "$shim"; sweep' EXIT INT TERM
script=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
printf '#!/bin/sh\nexec bash %q docker "$@"\n' "$script" > "$shim/docker"
chmod +x "$shim/docker"
export REAL_DOCKER PATH=$shim:$PATH
cargo test --locked --no-run "${TARGETS[@]}"
threads=1
filter=()
[[ -z ${CLUSTER_FILTER:-} ]] || filter=("$CLUSTER_FILTER")
echo "KEYCLOAK_RS_CLUSTER=1 cargo test ${TARGETS[*]} ${filter[*]:-} -- --test-threads=$threads"
log=$CLUSTER_LOG_DIR/cargo-test.log
( cargo test --locked --no-fail-fast "${TARGETS[@]}" -- ${filter[@]+"${filter[@]}"} --test-threads="$threads" \
    && echo 0 > "$CLUSTER_LOG_DIR/cargo-test.exit" || echo $? > "$CLUSTER_LOG_DIR/cargo-test.exit" ) > >(tee "$log") 2>&1 &
suite=$!
ci_bound_start 3000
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
status=$(cat "$CLUSTER_LOG_DIR/cargo-test.exit" 2> /dev/null || echo 1)
created=$(wc -l < "$CLUSTER_LOG_DIR/docker-created.log" | tr -d ' ')
dbs=$(grep -c -- "$PG_IMAGE" "$CLUSTER_LOG_DIR/docker-created.log" || true)
ran=$(grep -cE '^test .* \.\.\. ok$' "$log" || true)
echo "== test recap (exit $status) =="
echo "cluster: $created containers and networks created by the suite, $dbs database containers, $ran tests passed"
grep -E '^ *Running |^(test result|error: )|^failures:|panicked at' "$log" || true
grep -h -A40 'panicked at' "$log" | cut -c1-300 || true
# The suite returns at once, printing `skipped`, when KEYCLOAK_RS_CLUSTER did not reach it:
# a test that ran started a PostgreSQL container, so fewer containers than passed tests is a skip.
[[ $ran -gt 0 ]] || { echo "no test ran" >&2; status=1; }
[[ $dbs -ge $ran ]] || { echo "$ran tests passed but only $dbs database containers were started: the cluster tests skipped" >&2; status=1; }
if grep -q '^skipped: .* needs KEYCLOAK_RS_CLUSTER=1' "$log"; then
    echo "a test skipped itself: KEYCLOAK_RS_CLUSTER did not reach it" >&2
    status=1
fi
sweep
exit "$status"

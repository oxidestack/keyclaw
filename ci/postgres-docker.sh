#!/usr/bin/env bash
# The `postgres-docker` CI job: the Docker-mode tests of tests/postgres.rs, which skip themselves in the `postgres` job
# (it sets KEYCLOAK_RS_POSTGRES, see tests/postgres_support `needs_docker`). They start their own throwaway PostgreSQL
# (postgres:18.1-alpine) beside the oracle (quay.io/keycloak/keycloak:26.5.3, prebuilt for `db=postgres` as
# keycloak-rs-oracle-postgres:26.5.3) and compare keyclaw with it:
#   readiness_follows_the_database_as_the_oracle
#   readiness_with_cache_local_follows_the_database_as_the_oracle
#   pool_sizes_follow_the_db_pool_options_as_the_oracle
#   an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle
#   tls_follows_the_ssl_options_as_the_oracle
# They stop and pause the database server and read the health endpoint, so they run one at a time.
#
#   bash ci/postgres-docker.sh   from the repository root, on a runner with Docker (the GitHub-hosted ubuntu-24.04, no
#                                job container) or a workstation, Rust toolchain and submodules in place
#
# POSTGRES_DOCKER_REPEAT=<n> (default 0) then runs the two readiness tests n more times, one cargo run each, for the
# `workflow_dispatch` input `readiness_repeat`: the readiness comparison depends on timing (a cold JVM, the resolver's
# negative cache), so a single green run says little about it.
#
# Everything this starts is removed again, as in ci/postgres-swap.sh: a `docker` wrapper first on PATH labels every
# `run`, `create` and `network create` with `keycloak-rs.run=$KEYCLOAK_RS_RUN_ID`, and the sweep at exit removes what a
# killed test left by that label, then the images the suites built (unless POSTGRES_DOCKER_KEEP_IMAGES=1).
#
# A passing run that skipped is not a pass: the tests return at once when the external-server mode reaches them, and
# they would then print `ok`. So the job fails unless every run passed exactly the five tests and the containers the
# tests started add up to at least what the tests that passed start (`expected` below, replay mode: only the readiness
# tests start an oracle, the pool and TLS tests compare with recorded goldens). POSTGRES_DOCKER_BOUND (default 4800 s)
# bounds the whole run.
#   bash ci/postgres-docker.sh check <docker-created.log> <passed-tests-file>   the guard alone (ci/postgres-docker_test.sh)
set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/bounded.sh"

BUILT_IMAGES=(keycloak-rs-oracle-postgres:26.5.3 keycloak-rs-oracle-postgres-remote:26.5.3)
TARGETS=(--test postgres)
ALL_TESTS=(readiness_follows_the_database_as_the_oracle readiness_with_cache_local_follows_the_database_as_the_oracle
    pool_sizes_follow_the_db_pool_options_as_the_oracle an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle
    tls_follows_the_ssl_options_as_the_oracle)
READINESS_TESTS=("${ALL_TESTS[@]:0:2}")

# Containers a passed test starts at least, in replay mode: "<postgres> <oracle>". Readiness: the oracle's PostgreSQL and
# keyclaw's (two `start_pinned`) and the oracle container. Pool and TLS: one PostgreSQL, no oracle.
expected() { # TEST -> "<postgres> <oracle>"
    case $1 in
        readiness_*) echo "2 1" ;;
        *) echo "1 0" ;;
    esac
}

# guard CREATED_LOG PASSED_FILE: prints the recap line, returns 1 when fewer PostgreSQL or oracle containers were created
# than the passed tests (one name per line, repeats included) start at least.
guard() {
    local created=$1 passed=$2 t want_pg=0 want_or=0 e databases oracles
    while read -r t; do
        [[ -n $t ]] || continue
        e=$(expected "$t")
        want_pg=$((want_pg + ${e% *}))
        want_or=$((want_or + ${e#* }))
    done < "$passed"
    databases=$(grep -c -- 'postgres:18.1-alpine' "$created" || true)
    oracles=$(grep -cE -- 'keycloak-rs-oracle-postgres|keycloak/keycloak:' "$created" || true)
    echo "postgres-docker: $(grep -c . "$passed" || true) tests passed; PostgreSQL containers $databases (at least $want_pg), oracle containers $oracles (at least $want_or)"
    if [[ $databases -lt $want_pg || $oracles -lt $want_or ]]; then
        echo "fewer containers than the passed tests start: the Docker-mode tests skipped" >&2
        return 1
    fi
}

if [[ ${1:-} = check ]]; then
    guard "$2" "$3"
    exit $?
fi

# `bash ci/postgres-docker.sh docker <args>`: the `docker` the suites call in the test run (see ci/postgres-swap.sh).
if [[ ${1:-} = docker ]]; then
    shift
    label=(--label "keycloak-rs.run=$KEYCLOAK_RS_RUN_ID")
    case "${1:-} ${2:-}" in
        "run "* | "create "*) set -- "$1" "${label[@]}" "${@:2}" ;;
        "container run" | "container create" | "network create") set -- "$1" "$2" "${label[@]}" "${@:3}" ;;
        *) exec "$REAL_DOCKER" "$@" ;;
    esac
    echo "$*" >> "$DOCKER_LOG_DIR/docker-created.log"
    exec "$REAL_DOCKER" "$@"
fi

sweep() {
    local ids image
    ids=$(docker ps -aq --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker rm -f -v $ids > /dev/null 2>&1 || true
    ids=$(docker network ls -q --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker network rm $ids > /dev/null 2>&1 || true
    if [[ ${POSTGRES_DOCKER_KEEP_IMAGES:-} != 1 ]]; then
        for image in "${BUILT_IMAGES[@]}"; do
            docker image rm "$image" > /dev/null 2>&1 || true
        done
    fi
}

repeat=${POSTGRES_DOCKER_REPEAT:-0}
[[ $repeat =~ ^[0-9]+$ ]] || { echo "POSTGRES_DOCKER_REPEAT must be a number, got '$repeat'" >&2; exit 2; }
command -v docker > /dev/null || { echo "no docker client on PATH: this job needs the runner's Docker" >&2; exit 2; }
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'
# The external-server mode would skip every test below.
unset KEYCLOAK_RS_POSTGRES
export KEYCLOAK_RS_PG_TMPFS=1
KEYCLOAK_RS_RUN_ID=${GITHUB_RUN_ID:-local}-${GITHUB_JOB:-pgdocker}-$$
export KEYCLOAK_RS_RUN_ID
export DOCKER_LOG_DIR=${DOCKER_LOG_DIR:-$PWD/postgres-docker-logs}
mkdir -p "$DOCKER_LOG_DIR"
: > "$DOCKER_LOG_DIR/docker-created.log"
: > "$DOCKER_LOG_DIR/passed-tests.txt"
REAL_DOCKER=$(command -v docker)
shim=$(mktemp -d)
trap 'rm -rf "$shim"; sweep' EXIT INT TERM
script=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
printf '#!/bin/sh\nexec bash %q docker "$@"\n' "$script" > "$shim/docker"
chmod +x "$shim/docker"
export REAL_DOCKER PATH=$shim:$PATH
cargo test --locked --no-run "${TARGETS[@]}"

ci_bound_start 4800
status=0
passed_total=0
runs=0
# run <label> <test>...: one cargo run of the named tests, one at a time; sets run_status, adds to passed_total.
run() {
    local name=$1 log suite passed
    shift
    log=$DOCKER_LOG_DIR/cargo-test-$name.log
    echo "== $name: cargo test ${TARGETS[*]} -- --test-threads=1 --exact $* =="
    ( cargo test --locked --no-fail-fast "${TARGETS[@]}" -- --test-threads=1 --exact "$@" \
        && echo 0 > "$log.exit" || echo $? > "$log.exit" ) > >(tee "$log") 2>&1 &
    suite=$!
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
    [[ $(cat "$log.exit" 2> /dev/null || echo 1) = 0 ]] || status=1
    sed -n 's/^test \(.*\) \.\.\. ok$/\1/p' "$log" >> "$DOCKER_LOG_DIR/passed-tests.txt"
    passed=$(grep -c '^test .* \.\.\. ok$' "$log" || true)
    passed_total=$((passed_total + passed))
    runs=$((runs + 1))
    if [[ $passed -ne $# ]]; then
        echo "$name: $passed of $# tests passed" >&2
        status=1
    fi
    grep -h -A40 'panicked at' "$log" | cut -c1-300 || true
}

run all "${ALL_TESTS[@]}"
for ((i = 1; i <= repeat; i++)); do
    run "readiness-$i" "${READINESS_TESTS[@]}"
done

created=$(wc -l < "$DOCKER_LOG_DIR/docker-created.log" | tr -d ' ')
echo "== recap (status $status) =="
echo "postgres-docker: $runs cargo runs, $passed_total tests passed, $created containers and networks created"
guard "$DOCKER_LOG_DIR/docker-created.log" "$DOCKER_LOG_DIR/passed-tests.txt" || status=1
sweep
exit "$status"

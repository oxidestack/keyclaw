#!/usr/bin/env bash
# The `mysql-schema` CI job: the MariaDB/MySQL suites, which are opt-in
# (KEYCLOAK_RS_MYSQL=1) because each starts throwaway database containers (mirror.gcr.io/mariadb:11.8, mysql:8.4) and
# keycloak-rs as a child process that reaches them on a published 127.0.0.1 port:
#
#   MYSQL_SUITE=schema     tests/mysql_schema.rs, tests/mysql_start.rs, tests/mysql_upgrade.rs
#   MYSQL_SUITE=failures   tests/mysql_failures.rs, which compares against recorded goldens and
#                          starts the oracle (quay.io/keycloak/keycloak:26.5.3, `build --db=<vendor>` committed on
#                          first use as keycloak-rs-oracle-<vendor>:26.5.3) only when recording (KEYCLOAK_RS_RECORD=1);
#                          it prints a line per case, which the script counts
#   MYSQL_SUITE=pool       tests/mysql_pool.rs: the connection pool and the readiness check with the database
#                          stopped and started again. Unlike the suites above, which start a container per test, it
#                          needs a server it can stop and start itself, so this script starts one container per vendor
#                          (mirror.gcr.io/mariadb:11.8 on a free 127.0.0.1 port, root/root, labelled with the run id like
#                          every other container here), names them in KEYCLOAK_RS_MYSQL_{MARIADB,MYSQL}_PORT and gives the
#                          test their `docker stop` / `docker start` as KEYCLOAK_RS_MYSQL_{STOP,START}_<VENDOR>. It runs
#                          with --test-threads=1 (the test's header), whatever MYSQL_THREADS says. The tests return at
#                          once, and cargo calls it a pass, when a variable is missing, so the script counts the
#                          restarts of each server (the START command logs one to pool-restarts.log) and fails with none.
#   MYSQL_SUITE=store      tests/mysql_store.rs: realms served from the database, the realm list's order against the
#                          oracle's goldens, the scoped model reload. Run with --test-threads=1 (its header) and
#                          KEYCLOAK_RS_CHECK_SCOPED=1 (debug builds compare the scoped rows with the whole tables),
#                          whatever MYSQL_THREADS says.
#   MYSQL_SUITE=all        the four, the job `mysql-schema`'s setting: one cold build of the test
#                          binaries serves every run, which follow each other in the one job (schema first, then
#                          failures with --nocapture); each keeps its own checks, and a failure of the first does not
#                          hide the second's result (mysql_pool is the third group, mysql_store the fourth).
#
#   bash ci/mysql-schema.sh      from the repository root, on a runner with Docker (the GitHub-hosted ubuntu-24.04) or a
#                                workstation, Rust toolchain and submodules in place
#
# The job runs on the runner itself, which is a GitHub-hosted ubuntu-24.04 with no job container: `cargo test` and the
# containers it starts share one Docker daemon and one network namespace, so a published port is reachable on 127.0.0.1.
# The VM is the job's alone and is discarded with it; the sweep at exit and the bound on the run (ci/lib/bounded.sh)
# stay as defence.
#
# Everything this starts is removed again:
# - the suites' containers and networks: they remove each when their test ends. Their names carry the test process's pid,
#   which is not unique across jobs, so a `docker` wrapper first on PATH that adds
#   `--label keycloak-rs.run=$KEYCLOAK_RS_RUN_ID` to every `run`, `create` and `network create`; the sweep at exit removes
#   what a killed test left by that label.
# - the oracle images the failures suite builds on first use, at exit, with a plain `docker image rm`. The base images they
#   pull stay.
#
# MYSQL_THREADS (default 2; 4 left one mysql_upgrade case failing once under load locally) caps the tests run at once.
# The suites' `-v <checkout>/tests/mysql/tls:/certs` bind mounts resolve on the runner's own Docker daemon to the checkout,
# with no `docker cp` needed. MYSQL_LOG_DIR (default mysql-logs-<suite>) holds the run's log, for the job's artifact.
set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/bounded.sh"

BUILT_IMAGES=(keycloak-rs-oracle-mariadb:26.5.3 keycloak-rs-oracle-mysql:26.5.3)
SUITE=${MYSQL_SUITE:-all}
# The database images the suites run. They are pulled up front so a registry-mirror timeout (pipeline 01a207a9:
# `docker run mirror.gcr.io/mysql:8.4` i/o timeout, which failed mysql_validate_strategy) is retried, and one that persists
# fails the job as an image-pull failure (exit 125), never as a test assertion. MYSQL_PULL_IMAGES overrides the list.
DB_IMAGES=(${MYSQL_PULL_IMAGES:-mirror.gcr.io/mariadb:11.8 mirror.gcr.io/mysql:8.4})
SCHEMA_TARGETS=(--test mysql_schema --test mysql_start --test mysql_upgrade)
FAILURES_TARGETS=(--test mysql_failures)
POOL_TARGETS=(--test mysql_pool)
STORE_TARGETS=(--test mysql_store)
case $SUITE in
    schema) TARGETS=("${SCHEMA_TARGETS[@]}") ;;
    failures) TARGETS=("${FAILURES_TARGETS[@]}") ;;
    pool) TARGETS=("${POOL_TARGETS[@]}") ;;
    store) TARGETS=("${STORE_TARGETS[@]}") ;;
    all) TARGETS=("${SCHEMA_TARGETS[@]}" "${FAILURES_TARGETS[@]}" "${POOL_TARGETS[@]}" "${STORE_TARGETS[@]}") ;;
    *) echo "MYSQL_SUITE is schema, failures, pool, store or all, not '$SUITE'" >&2; exit 2 ;;
esac

# `bash ci/mysql-schema.sh docker <args>`: the `docker` the suites call in the test run. It labels what they
# create with this job's run id, logs each creation to $MYSQL_LOG_DIR/docker-created.log (the recap counts them), and
# runs the real client ($REAL_DOCKER) with everything else unchanged.
if [[ ${1:-} = docker ]]; then
    shift
    label=(--label "keycloak-rs.run=$KEYCLOAK_RS_RUN_ID")
    case "${1:-} ${2:-}" in
        "run "* | "create "*) set -- "$1" "${label[@]}" "${@:2}" ;;
        "container run" | "container create" | "network create") set -- "$1" "$2" "${label[@]}" "${@:3}" ;;
        *) exec "$REAL_DOCKER" "$@" ;;
    esac
    # A throwaway database server (the suites' own `docker run` of a vendor image) keeps its data directory in memory:
    # a database fsyncs every commit and the runner's disk is slow for that. Not the pool servers
    # (keycloak-rs-ci-pool-*, started below through this same wrapper): mysql_pool stops and starts them and needs the
    # data to survive. MYSQL_NO_TMPFS=1 turns it off.
    if [[ ${1:-} = run && -z ${MYSQL_NO_TMPFS:-} && " $* " != *" keycloak-rs-ci-pool-"* && " $* " =~ \ mirror\.gcr\.io/(mariadb|mysql): ]]; then
        set -- run --tmpfs /var/lib/mysql:rw,size=2g "${@:2}"
    fi
    echo "$*" >> "$MYSQL_LOG_DIR/docker-created.log"
    exec "$REAL_DOCKER" "$@"
fi

# Containers first (a network with a container attached cannot go), then networks, then the built images.
sweep() {
    local ids image
    ids=$(docker ps -aq --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker rm -f -v $ids > /dev/null 2>&1 || true
    ids=$(docker network ls -q --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker network rm $ids > /dev/null 2>&1 || true
    if [[ ${MYSQL_KEEP_IMAGES:-} != 1 ]]; then
        for image in "${BUILT_IMAGES[@]}"; do
            docker image rm "$image" > /dev/null 2>&1 || true
        done
    fi
}

# Pull each of IMAGE... with up to MYSQL_PULL_ATTEMPTS tries (default 4) and MYSQL_PULL_BACKOFF seconds (default 15, doubled
# each time) between them. Status 125 and the line "== image pull failed ==" when one still fails: infrastructure, not a test.
pull_images() { # IMAGE...
    local image attempt=1 max=${MYSQL_PULL_ATTEMPTS:-4} wait
    for image in "$@"; do
        attempt=1
        wait=${MYSQL_PULL_BACKOFF:-15}
        until "${REAL_DOCKER:-docker}" pull -q "$image" > /dev/null; do
            if ((attempt >= max)); then
                echo "== image pull failed: $image could not be pulled in $max attempts; the registry or its mirror is unreachable (infrastructure, no test ran); rerun the job ==" >&2
                return 125
            fi
            echo "pull of $image failed (attempt $attempt of $max); retrying in $wait s" >&2
            sleep "$wait"
            attempt=$((attempt + 1))
            wait=$((wait * 2))
        done
        echo "image $image present"
    done
}

# `bash ci/mysql-schema.sh pull IMAGE...` runs just the pull, for the retry's own test (ci/mysql-schema_test.sh).
if [[ ${1:-} = pull ]]; then
    shift
    pull_images "$@"
    exit $?
fi

# The database image of VENDOR among DB_IMAGES.
pool_image() { # VENDOR
    local image
    for image in "${DB_IMAGES[@]}"; do
        [[ $image == *"/$1:"* || $image == "$1:"* ]] && { echo "$image"; return 0; }
    done
    echo "no $1 image in DB_IMAGES (${DB_IMAGES[*]})" >&2
    return 1
}

# A free 127.0.0.1 port: a random one nothing answers on (a container's published port must stay the same across
# `docker stop` / `docker start`, which a random published port does not promise).
free_port() {
    local p
    for _ in $(seq 1 50); do
        p=$((20000 + RANDOM % 20000))
        (echo > "/dev/tcp/127.0.0.1/$p") 2> /dev/null || { echo "$p"; return 0; }
    done
    return 1
}

# Starts the database container of VENDOR for tests/mysql_pool.rs as keycloak-rs-ci-pool-VENDOR-$$ and exports the test's
# variables for it; returns once it answers SQL over TCP (the image's init server listens on a socket only).
start_pool_server() { # VENDOR
    local vendor=$1 name port image rootenv client i
    name=keycloak-rs-ci-pool-$vendor-$$
    image=$(pool_image "$vendor") || return 1
    if [[ $vendor = mariadb ]]; then rootenv=MARIADB_ROOT_PASSWORD client=mariadb; else rootenv=MYSQL_ROOT_PASSWORD client=mysql; fi
    # Docker on the hosted runner sometimes refuses the port publish ("driver failed programming external
    # connectivity") and leaves the created container behind: remove it, pick another port and run again, with
    # backoff, naming each retry. A start that fails on every attempt fails the caller.
    local attempts=${MYSQL_POOL_ATTEMPTS:-5} delay=${MYSQL_POOL_BACKOFF:-5} attempt=1 status
    while :; do
        port=$(free_port) || return 1
        docker run -d --name "$name" -p "127.0.0.1:$port:3306" -e "$rootenv=root" "$image" > /dev/null
        status=$?
        [[ $status -eq 0 ]] && break
        docker rm -f -v "$name" > /dev/null 2>&1 || true
        if [[ $attempt -ge $attempts ]]; then
            echo "pool server $name: start failed $attempts times, giving up (last exit $status)" >&2
            return 1
        fi
        echo "pool server $name: start failed on attempt $attempt of $attempts (exit $status); retrying in ${delay}s" >&2
        sleep "$delay"
        delay=$((delay * 2))
        attempt=$((attempt + 1))
    done
    [[ $attempt -eq 1 ]] || echo "pool server $name: started on attempt $attempt of $attempts"
    for i in $(seq 1 120); do
        docker exec "$name" "$client" -uroot -proot -h127.0.0.1 -e 'SELECT 1' > /dev/null 2>&1 && break
        [[ $i -lt 120 ]] || { echo "$vendor did not become ready in $name" >&2; return 1; }
        sleep 2
    done
    local upper
    upper=$(echo "$vendor" | tr '[:lower:]' '[:upper:]')
    export "KEYCLOAK_RS_MYSQL_${upper}_PORT=$port" \
        "KEYCLOAK_RS_MYSQL_STOP_${upper}=docker stop -t 30 $name" \
        "KEYCLOAK_RS_MYSQL_START_${upper}=echo $vendor >> '${MYSQL_LOG_DIR:-/dev/null}/pool-restarts.log'; docker start $name"
    echo "pool server $name ($image) on 127.0.0.1:$port"
}

# `bash ci/mysql-schema.sh pool-env`: what the pool group sets, for the test of it (ci/mysql-schema_test.sh).
if [[ ${1:-} = pool-env ]]; then
    start_pool_server "${2:?vendor}" && env | grep '^KEYCLOAK_RS_MYSQL_' | sort
    exit $?
fi

command -v docker > /dev/null || { echo "no docker client on PATH: this job needs the runner's Docker" >&2; exit 2; }
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'
export KEYCLOAK_RS_MYSQL=1
# One id for this run: the label every container and network the suite creates carries, and the sweep's filter.
KEYCLOAK_RS_RUN_ID=${GITHUB_RUN_ID:-local}-${GITHUB_JOB:-mysql}-$$
export KEYCLOAK_RS_RUN_ID
export MYSQL_LOG_DIR=${MYSQL_LOG_DIR:-$PWD/mysql-logs-$SUITE}
mkdir -p "$MYSQL_LOG_DIR"
: > "$MYSQL_LOG_DIR/docker-created.log"
REAL_DOCKER=$(command -v docker)
shim=$(mktemp -d)
trap 'rm -rf "$shim"; sweep' EXIT INT TERM
script=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
printf '#!/bin/sh\nexec bash %q docker "$@"\n' "$script" > "$shim/docker"
chmod +x "$shim/docker"
export REAL_DOCKER PATH=$shim:$PATH
pull_images "${DB_IMAGES[@]}" || exit $?
cargo test --locked --no-run "${TARGETS[@]}"
threads=${MYSQL_THREADS:-2}
log=$MYSQL_LOG_DIR/cargo-test.log
# One run per group of targets; each happens whatever the one before it did, the exit file holds the first failure.
run_group() { # TARGET... (the failures group prints a line per case, which only --nocapture shows)
    local extra=()
    [[ $2 != "${FAILURES_TARGETS[1]}" ]] || extra=(--nocapture)
    echo "KEYCLOAK_RS_MYSQL=1 cargo test $* -- --test-threads=$threads ${extra[*]:-}"
    local status=0 before after
    before=$(grep -cE 'mirror.gcr.io/(mariadb|mysql):' "$MYSQL_LOG_DIR/docker-created.log" || true)
    cargo test --locked --no-fail-fast "$@" -- --test-threads="$threads" ${extra[@]+"${extra[@]}"} || status=$?
    # A group that started no database did not run its tests (KEYCLOAK_RS_MYSQL did not reach them): its own proof.
    after=$(grep -cE 'mirror.gcr.io/(mariadb|mysql):' "$MYSQL_LOG_DIR/docker-created.log" || true)
    echo "mysql group $2: $((after - before)) database containers"
    [[ $((after - before)) -gt 0 ]] || { echo "no database container was started by $2: the MariaDB/MySQL tests did not run" >&2; status=1; }
    return $status
}
# mysql_pool: one server per vendor of this group's own, stopped and started by the test itself, and one
# thread (the test's header). Its servers go with the group, whatever happened.
run_pool_group() {
    local status=0 vendor restarts
    echo "KEYCLOAK_RS_MYSQL=1 cargo test ${POOL_TARGETS[*]} -- --test-threads=1"
    for vendor in mariadb mysql; do
        start_pool_server "$vendor" || { echo "no pool server for $vendor" >&2; status=1; }
    done
    if [[ $status -eq 0 ]]; then
        cargo test --locked --no-fail-fast "${POOL_TARGETS[@]}" -- --test-threads=1 || status=$?
    fi
    docker rm -f -v "keycloak-rs-ci-pool-mariadb-$$" "keycloak-rs-ci-pool-mysql-$$" > /dev/null 2>&1 || true
    # The tests return at once without their servers or stop/start commands, and cargo calls that a pass: the proof
    # that the readiness tests ran is the start command each of them ran after stopping its server.
    for vendor in mariadb mysql; do
        restarts=$(grep -c "^$vendor\$" "$MYSQL_LOG_DIR/pool-restarts.log" 2> /dev/null || true)
        echo "mysql group mysql_pool: $vendor server restarted $restarts times"
        [[ ${restarts:-0} -gt 0 ]] || { echo "mysql_pool never restarted its $vendor server: its readiness test did not run" >&2; status=1; }
    done
    return $status
}
# mysql_store: a container per test like the first groups, but one thread and the scoped-read check.
run_store_group() {
    local status=0 before after
    echo "KEYCLOAK_RS_MYSQL=1 KEYCLOAK_RS_CHECK_SCOPED=1 cargo test ${STORE_TARGETS[*]} -- --test-threads=1"
    before=$(grep -cE 'mirror.gcr.io/(mariadb|mysql):' "$MYSQL_LOG_DIR/docker-created.log" || true)
    KEYCLOAK_RS_CHECK_SCOPED=1 cargo test --locked --no-fail-fast "${STORE_TARGETS[@]}" -- --test-threads=1 || status=$?
    after=$(grep -cE 'mirror.gcr.io/(mariadb|mysql):' "$MYSQL_LOG_DIR/docker-created.log" || true)
    echo "mysql group mysql_store: $((after - before)) database containers"
    [[ $((after - before)) -gt 0 ]] || { echo "no database container was started by mysql_store: its tests did not run" >&2; status=1; }
    return $status
}
(
    worst=0
    if [[ $SUITE = schema || $SUITE = all ]]; then
        run_group "${SCHEMA_TARGETS[@]}" || worst=$?
    fi
    if [[ $SUITE = failures || $SUITE = all ]]; then
        run_group "${FAILURES_TARGETS[@]}" || { code=$?; [[ $worst -ne 0 ]] || worst=$code; }
    fi
    if [[ $SUITE = pool || $SUITE = all ]]; then
        run_pool_group || { code=$?; [[ $worst -ne 0 ]] || worst=$code; }
    fi
    if [[ $SUITE = store || $SUITE = all ]]; then
        run_store_group || { code=$?; [[ $worst -ne 0 ]] || worst=$code; }
    fi
    echo "$worst" > "$MYSQL_LOG_DIR/cargo-test.exit"
) > >(tee "$log") 2>&1 &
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
status=$(cat "$MYSQL_LOG_DIR/cargo-test.exit" 2> /dev/null || echo 1)
created=$(wc -l < "$MYSQL_LOG_DIR/docker-created.log" | tr -d ' ')
dbs=$(grep -cE 'mirror.gcr.io/(mariadb|mysql):' "$MYSQL_LOG_DIR/docker-created.log" || true)
echo "== test recap (exit $status) =="
echo "mysql-$SUITE: $created containers and networks created by the suites, $dbs database containers"
grep -E '^ *Running |^(test result|error: )|^failures:|panicked at' "$log" || true
grep -h -A40 'panicked at' "$log" | cut -c1-300 || true
# A passing run that started no database is not a pass: KEYCLOAK_RS_MYSQL did not reach the tests.
[[ $dbs -gt 0 ]] || { echo "no database container was started: the MariaDB/MySQL tests did not run" >&2; status=1; }
# The failures suite replays recorded goldens and starts no oracle (only KEYCLOAK_RS_RECORD=1 does), so its proof is
# the per-case line the test prints (run with --nocapture): at least one case for each vendor.
if [[ $SUITE = failures || $SUITE = all ]]; then
    for vendor in mariadb mysql; do
        ran=$(grep -c "^mysql-failures case .* on $vendor: ran\$" "$log" || true)
        echo "mysql-failures: $ran cases ran on $vendor"
        [[ $ran -gt 0 ]] || { echo "no failure case ran on $vendor" >&2; status=1; }
    done
fi
sweep
exit "$status"

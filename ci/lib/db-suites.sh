# shellcheck shell=bash
# Sourced by ci/mssql-suites.sh and ci/oracle-suites.sh: every suite of one database, on an amd64 machine with Docker.
#
# A suite whose variables are missing, or that cannot reach its server, returns early and "passes", so each suite is
# judged by the database as well as by cargo: the server's cumulative connection counter is read before and after, and a
# suite during which it did not move never reached the database. Every container and network the run creates is labelled
# (through a `docker` wrapper first on PATH, which the suites' own `docker` calls go through) and removed at exit, as is
# every image the run had to pull or build; an image that was already there stays.

# Whether the suite reached the database: the counter before, after, and what reading it adds by itself. A counter that
# went back means the server restarted during the suite, which only the suite itself does (the readiness targets).
db_reached() { # BEFORE AFTER PROBE_COST
    [[ $1 =~ ^[0-9]+$ && $2 =~ ^[0-9]+$ ]] || return 1
    (($2 < $1 || $2 - $1 > $3))
}

db_require() { # WHAT COMMAND...
    local what=$1
    shift
    "$@" > /dev/null 2>&1 || {
        echo "$DB_NAME: missing $what (\`$*\` fails)" >&2
        exit 2
    }
}

# The machine, before anything is built or started.
db_check_host() { # PORT...
    [[ $(uname -m) == x86_64 ]] || {
        echo "$DB_NAME: run this on an amd64 machine, never an emulated one" >&2
        exit 2
    }
    db_require "a Docker daemon this user may use" docker info
    db_require "cargo" cargo --version
    db_require "curl" curl --version
    db_require "python3" python3 --version
    local p
    for p in "$@"; do
        if (exec 3<> "/dev/tcp/127.0.0.1/$p") 2> /dev/null; then
            echo "$DB_NAME: something already listens on 127.0.0.1:$p, which the suites need" >&2
            exit 2
        fi
    done
}

db_init() { # NAME
    DB_NAME=$1
    DB_FAILED=0
    DB_IMAGES_TO_REMOVE=()
    DB_LOGS=${DB_SUITE_LOGS:-$PWD/$DB_NAME-logs}
    mkdir -p "$DB_LOGS"
    : > "$DB_LOGS/SUMMARY"
}

# The work directory, the `docker` wrapper and the sweep at exit. After db_check_host: nothing exists before it.
db_start() {
    DB_WORK=$(mktemp -d)
    chmod 755 "$DB_WORK"
    export KEYCLOAK_RS_RUN_ID="$DB_NAME-$$-$(date +%s)"
    export KEYCLOAK_RS_LDAP_IMAGE="keycloak-rs-ldap:$KEYCLOAK_RS_RUN_ID"
    REAL_DOCKER=$(command -v docker)
    export REAL_DOCKER DB_NAME
    mkdir "$DB_WORK/bin"
    cat > "$DB_WORK/bin/docker" << 'WRAPPER'
#!/usr/bin/env bash
label=(--label "keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" --label "keyclaw.db-suites=$DB_NAME")
case "${1:-} ${2:-}" in
    "run "* | "create "*) exec "$REAL_DOCKER" "$1" "${label[@]}" "${@:2}" ;;
    "container run" | "container create" | "network create") exec "$REAL_DOCKER" "$1" "$2" "${label[@]}" "${@:3}" ;;
    *) exec "$REAL_DOCKER" "$@" ;;
esac
WRAPPER
    chmod 755 "$DB_WORK/bin/docker"
    export PATH="$DB_WORK/bin:$PATH"
    trap db_finish EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # What an earlier run of this script left when it was killed without its cleanup.
    db_sweep "keyclaw.db-suites=$DB_NAME"
}

db_sweep() { # LABEL
    local ids
    ids=$(docker ps -aq --filter "label=$1")
    # shellcheck disable=SC2086  # one id per word
    [[ -z $ids ]] || docker rm -f -v $ids > /dev/null 2>&1 || true
    ids=$(docker network ls -q --filter "label=$1")
    # shellcheck disable=SC2086
    [[ -z $ids ]] || docker network rm $ids > /dev/null 2>&1 || true
}

db_finish() {
    local image
    db_sweep "keycloak-rs.run=$KEYCLOAK_RS_RUN_ID"
    for image in "${DB_IMAGES_TO_REMOVE[@]}" "$KEYCLOAK_RS_LDAP_IMAGE"; do
        docker image rm "$image" > /dev/null 2>&1 || true
    done
    rm -rf "$DB_WORK" 2> /dev/null || true
}

# Pulls IMAGE unless it is there, and remembers to remove what it pulled.
db_image() { # IMAGE
    docker image inspect "$1" > /dev/null 2>&1 && return 0
    local attempt
    for attempt in 1 2 3; do
        if docker pull -q "$1" > /dev/null; then
            DB_IMAGES_TO_REMOVE+=("$1")
            return 0
        fi
        sleep $((attempt * 15))
    done
    echo "$DB_NAME: the image $1 cannot be pulled" >&2
    exit 1
}

# Builds the test binaries once, so that no suite's time or bound includes a build.
db_build() { # TARGET...
    local t args=()
    for t in "$@"; do args+=(--test "$t"); done
    cargo test --locked --no-run "${args[@]}"
}

# One suite with the environment it is called in. COUNTER prints the database's connection counter.
db_suite() { # TARGET COUNTER PROBE_COST
    local target=$1 counter=$2 cost=$3 before after code started=$SECONDS verdict=
    before=$("$counter") || before=
    echo "== $target"
    set +e
    timeout -k 30 "${SUITE_BOUND:-7200}" cargo test --locked --no-fail-fast --test "$target" -- --test-threads=1 --nocapture 2>&1 |
        tee "$DB_LOGS/$target.log"
    code=${PIPESTATUS[0]}
    set -e
    after=$("$counter") || after=
    if ((code != 0)); then
        verdict="FAILED (cargo exit $code)"
    elif ! db_reached "$before" "$after" "$cost"; then
        verdict="FAILED (never reached the database)"
    else
        verdict=ok
    fi
    [[ $verdict == ok ]] || DB_FAILED=$((DB_FAILED + 1))
    echo "$target: $verdict, $((SECONDS - started)) s, connections ${before:-?} -> ${after:-?}" | tee -a "$DB_LOGS/SUMMARY"
}

db_report() {
    echo "== $DB_NAME"
    cat "$DB_LOGS/SUMMARY"
    if ((DB_FAILED)); then
        echo "$DB_NAME: $DB_FAILED suite(s) failed" >&2
        exit 1
    fi
}

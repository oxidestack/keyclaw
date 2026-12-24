#!/usr/bin/env bash
# The `test-oracle-docker` and `test-process-docker` CI jobs (ci-w131): the scenarios that need a Docker
# engine, the ones with an `ldap` sidecar (`needs_docker` in tests/oracle.rs and tests/process.rs), replayed against
# keycloak-rs. `test-oracle-<i>of<n>` and `test-process` run the rest with KEYCLOAK_RS_NO_DOCKER=1; these jobs set
# KEYCLOAK_RS_ONLY_DOCKER=1, the complement by the same predicate, and fail when it selects nothing.
#
#   bash ci/scenario-docker.sh oracle|process
#                                from the repository root, on a runner with Docker (the GitHub-hosted ubuntu-24.04, no
#                                job container) or a workstation, Rust toolchain and submodules in place. The suite is
#                                the test target (tests/<suite>.rs) and its test function (`scenarios_match_the_oracle`
#                                or `process_scenarios_match_the_oracle`).
#
# The job runs on the runner itself: `cargo test` and the directory sidecar it starts share one Docker daemon and one
# network namespace, so the sidecar's published port is reachable on 127.0.0.1, where keycloak-rs connects to it. The VM
# is the job's alone and is discarded with it; the sweep at exit and the bound on the run (ci/lib/bounded.sh) stay as
# defence.
#
# Every scenario's server home (tests/oracle.rs, tests/process.rs: std::env::temp_dir()) holds a ~67 MB H2 dev-file
# database that the server fsyncs. The job points TMPDIR at a tmpfs it mounts for that (see the job in ci.yml); the
# binary is then copied there rather than hard-linked (another filesystem than the workspace,
# tests/common/keyclaw_home.rs), and the home is removed when its scenario ends.
#
# What this starts is removed again:
# - the directory sidecars (`keycloak-rs-ldap-<scenario>-<pid>`): the harness removes each when its scenario ends; a
#   second sweep at exit removes any a killed test left, by this run's label only.
# - the sidecar image (keycloak-rs-ldap:26.5.3, built from tests/fixtures/ldap/ before the tests start), removed at exit; the
#   base images it is built FROM stay.
set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/bounded.sh"

SUITE=${1:-}
case $SUITE in
    oracle) TEST_FN=scenarios_match_the_oracle ;;
    process) TEST_FN=process_scenarios_match_the_oracle ;;
    *)
        echo "usage: bash ci/scenario-docker.sh oracle|process" >&2
        exit 2
        ;;
esac

# A tag of this run's own: a runner's Docker daemon may be shared with other runs (tests/common/ldap.rs reads it).
SIDECAR_IMAGE=keycloak-rs-ldap:26.5.3-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-${GITHUB_JOB:-$$}
export KEYCLOAK_RS_LDAP_IMAGE=$SIDECAR_IMAGE

# The harness labels every sidecar it starts `keycloak-rs.run=$KEYCLOAK_RS_RUN_ID` (tests/common/ldap.rs);
# this job's id is set below, so the sweep removes exactly this run's containers, whatever their names or creation order.
sweep() {
    local ids
    ids=$(docker ps -aq --filter "label=keycloak-rs.run=$KEYCLOAK_RS_RUN_ID" 2> /dev/null || true)
    [[ -z $ids ]] || docker rm -f -v $ids > /dev/null 2>&1 || true
    docker image rm -f "$SIDECAR_IMAGE" > /dev/null 2>&1 || true
}

command -v docker > /dev/null || { echo "no docker client on PATH: this job needs the runner's Docker" >&2; exit 2; }
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'
# One id for this run: the label every sidecar carries (tests/common/ldap.rs), and the sweep's filter.
KEYCLOAK_RS_RUN_ID=${GITHUB_RUN_ID:-local}-${GITHUB_JOB:-scenario-$SUITE}-$$
export KEYCLOAK_RS_RUN_ID
trap sweep EXIT INT TERM
export KEYCLOAK_RS_ONLY_DOCKER=1
export KEYCLOAK_RS_DUMP=${KEYCLOAK_RS_DUMP:-$PWD/scenario-actuals}
mkdir -p "$KEYCLOAK_RS_DUMP"
cargo test --locked --no-run --test "$SUITE"
# The sidecar image is built here, once, before any scenario: a stalled Maven download is cut at 10 min and retried
# (the first public run lost 45 min to builds that stalled inside two scenarios in a row), and
# the tests find the image present. A build that fails three times fails the job with its own log, not a bound.
build_sidecar() {
    local attempt
    for attempt in 1 2 3; do
        if timeout 600 docker build --progress=plain -t "$SIDECAR_IMAGE" tests/fixtures/ldap; then
            return 0
        fi
        echo "sidecar image build attempt $attempt failed" >&2
        sleep $((attempt * 10))
    done
    return 1
}
build_sidecar || { echo "the directory sidecar image did not build" >&2; exit 1; }
echo "cargo test --test $SUITE $TEST_FN (KEYCLOAK_RS_ONLY_DOCKER)"
# The whole run goes to a file as well, and its recap is printed at the end (as in `test`).
( cargo test --locked --no-fail-fast --test "$SUITE" "$TEST_FN" -- --nocapture \
    && echo 0 > "$KEYCLOAK_RS_DUMP/cargo-test.exit" || echo $? > "$KEYCLOAK_RS_DUMP/cargo-test.exit" ) > >(tee "$KEYCLOAK_RS_DUMP/cargo-test.log") 2>&1 &
suite=$!
ci_bound_start 2700
while kill -0 "$suite" 2> /dev/null; do
    if ci_bound_expired; then
        ci_bound_giveup "$suite" "$KEYCLOAK_RS_DUMP/cargo-test.log"
        sweep
        exit 124
    fi
    sleep 5
done
wait "$suite" || true
sleep 1 # the log's tee drains
status=$(cat "$KEYCLOAK_RS_DUMP/cargo-test.exit" 2> /dev/null || echo 1)
echo "== test recap (exit $status) =="
grep -E '^docker scenario:|^KEYCLOAK_RS_ONLY_DOCKER:' "$KEYCLOAK_RS_DUMP/cargo-test.log" || true
grep -E '^(test result|error: )|^failures:|panicked at|difference\(s\)' "$KEYCLOAK_RS_DUMP/cargo-test.log" || true
grep -h -A40 'panicked at' "$KEYCLOAK_RS_DUMP/cargo-test.log" | cut -c1-300 || true
# A passing run that replayed no scenario is not a pass: the cargo line must say the test ran and the harness counted.
grep -q '^docker scenario:' "$KEYCLOAK_RS_DUMP/cargo-test.log" || { echo "no Docker scenario ran" >&2; status=1; }
# A test that could not start its directory sidecar skips itself and cargo calls that a pass: here it is a failure.
if grep -q '^no directory sidecar, test skipped' "$KEYCLOAK_RS_DUMP/cargo-test.log"; then
    echo "a test skipped itself: its directory sidecar did not start" >&2
    status=1
fi
sweep
exit "$status"

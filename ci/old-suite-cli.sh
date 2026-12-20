#!/usr/bin/env bash
# The `old-suite-cli` CI job: upstream's old Arquillian suite, cli tranche (the 71 kcadm.sh/kcreg.sh tests of
# testsuite/.../cli, unmodified), against the Rust CLIs. Three runs of upstream-tests/old-suite/run.sh, as
# `make upstream-old-tests-cli` does locally:
#   oracle-distribution  CLIENT_CLI=dist  the baseline: upstream's server and its Java kcadm/kcreg      -> target/oracle-distribution
#   oracle-distribution  CLIENT_CLI=rs    client-cli-rs alone, on upstream's server                     -> target/oracle-distribution-cli-rs
#   rs                   CLIENT_CLI=rs    client-cli-rs on the keycloak-rs image built from this checkout -> target/rs-cli-rs
# then every test's result, the tallies and the diffs against the baseline are printed (the log and, on a failure, the job's artifact are the record), and each label is gated by
# upstream-tests/old-suite/cli-gate.py: the two baseline runs must pass all 71, the rs run all but the entries of
# upstream-tests/old-suite/cli-expected-failures.txt, each naming its ticket.
#
#   bash ci/old-suite-cli.sh      from the repository root, on a runner with Docker, make, Python 3 and rsync
#                                 (the GitHub-hosted ubuntu-24.04 with no job container), submodules
#                                 (upstream/keycloak, crates/client-cli-rs and the image's others) checked out
#
# run.sh starts Maven and Rust containers of its own and bind-mounts the checkout into them. On the runner the checkout
# is on the daemon's own filesystem, so run.sh's `-v "$REPO":/repo` names a real host path. The VM is the job's alone
# and is discarded with it; everything run.sh starts is still removed at exit, and the run is bounded
# (ci/lib/bounded.sh), as defence:
# - the image `make image` builds, under a fixed per-job tag; the oracle image the Dockerfile builds `FROM` stays;
# - the containers run.sh starts, all named $PREFIX-*, which a sweep by that name removes (and `docker run --rm` does when
#   the run ends);
# - the Docker volume run.sh uses for cargo's home and target (Maven's repository is the host directory $M2_DIR). The suite's own build tree and
#   results are under upstream-tests/old-suite/target in the workspace, which the job uploads when it fails.
#
# Only linux/<the runner's architecture> runs: nothing here names a platform.
set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/bounded.sh"

JOB=${GITHUB_RUN_ID:-${OLD_SUITE_JOB:-local}}-$$
IMAGE=${IMAGE:-keycloak-rs-ci:old-suite-cli-$JOB}
PREFIX=keycloak-rs-ci-old-suite-cli-$JOB
# Maven's repository: a host directory the job caches between runs (ci.yml), unless the caller names another.
M2_DIR=${M2_DIR:-$PWD/target/old-suite-m2}
CARGO_VOLUME=$PREFIX-cargo

# Everything this job started, by name: containers, volumes, the image.
sweep() {
    local ids
    ids=$(docker ps -aq --filter "name=^$PREFIX" 2> /dev/null) || ids=
    # shellcheck disable=SC2086 # a list of ids
    [[ -z $ids ]] || docker rm -f -v $ids > /dev/null 2>&1 || true
    docker volume rm -f "$CARGO_VOLUME" > /dev/null 2>&1 || true
    docker image rm -f "$IMAGE" > /dev/null 2>&1 || true
}

# One run.sh run; its exit is Maven's (1 = tests failed, which the gate judges), anything above is a broken run.
run() { # TARGET CLIENT_CLI
    local code=0
    echo "=== run.sh $1 cli (CLIENT_CLI=$2)"
    CLIENT_CLI=$2 IMAGE=$IMAGE MAVEN_IMAGE=${MAVEN_IMAGE:-maven:3.9.16-eclipse-temurin-21-noble} NAME_PREFIX=$PREFIX \
        M2_DIR=$M2_DIR CLI_CARGO_VOLUME=$CARGO_VOLUME upstream-tests/old-suite/run.sh "$1" cli || code=$?
    echo "=== run.sh $1 cli (CLIENT_CLI=$2): exit $code"
    [[ $code -le 1 ]] || { echo "run.sh exited $code: a broken run, not failing tests" >&2; exit "$code"; }
}

[[ -e upstream/keycloak/.git && -e crates/h2-rs/.git && -e crates/client-cli-rs/.git ]] || {
    echo "the submodules are not checked out (the job's submodule steps come first)" >&2
    exit 2
}
for tool in docker make python3 rsync; do
    command -v "$tool" > /dev/null || { echo "$tool is not on PATH: the job's runner provides it" >&2; exit 2; }
done
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'
trap sweep EXIT INT TERM
# IMAGE_SOURCE empty: the image carries no label of the checkout's remote.
make image IMAGE="$IMAGE" IMAGE_SOURCE=
suite() {
    run oracle-distribution dist
    run oracle-distribution rs
    run rs rs
}
# The suite's output is copied to a file as well, so a give-up can name the Maven class that was running.
runlog=$(mktemp)
suite > >(tee "$runlog") 2>&1 &
runs=$!
ci_bound_start 7800
while kill -0 "$runs" 2> /dev/null; do
    if ci_bound_expired; then
        ci_bound_giveup "$runs" "$runlog"
        sweep
        exit 124
    fi
    sleep 5
done
wait "$runs"
sleep 1 # the log's tee drains

echo "=== every test, per label"
for label in oracle-distribution oracle-distribution-cli-rs rs-cli-rs; do
    echo "--- $label"
    python3 -I upstream-tests/results.py list "old-suite/$label"
done
echo "=== tallies"
python3 -I upstream-tests/results.py tally old-suite/oracle-distribution old-suite/oracle-distribution-cli-rs old-suite/rs-cli-rs
echo "=== diffs against the baseline (tests whose status differs)"
python3 -I upstream-tests/results.py diff old-suite/oracle-distribution old-suite/oracle-distribution-cli-rs
python3 -I upstream-tests/results.py diff old-suite/oracle-distribution old-suite/rs-cli-rs
echo "=== commonest failures on keycloak-rs"
python3 -I upstream-tests/results.py failures old-suite/rs-cli-rs || true
echo "=== gate"
status=0
python3 -I upstream-tests/old-suite/cli-gate.py oracle-distribution || status=1
python3 -I upstream-tests/old-suite/cli-gate.py oracle-distribution-cli-rs || status=1
python3 -I upstream-tests/old-suite/cli-gate.py rs-cli-rs upstream-tests/old-suite/cli-expected-failures.txt || status=1
exit "$status"

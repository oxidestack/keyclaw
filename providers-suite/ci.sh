#!/usr/bin/env bash
# The `providers-suite` CI job: the published-providers suite on the oracle image and on the keycloak-rs image built from
# this checkout, gated on providers-suite/expected-red.txt.
#
#   bash providers-suite/ci.sh     from the repository root, on a runner with Docker, make, Python 3 and curl
#
# What this starts is removed at exit, as defence (the VM is the job's alone): the image built by `make image` under a
# fixed tag, and the `keycloak-rs-provsuite-*` containers run.py removes itself after each JAR.
set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../ci/lib/bounded.sh"

IMAGE=${IMAGE:-keycloak-rs-ci:providers}

[[ -e upstream/keycloak/.git && -e crates/h2-rs/.git ]] || {
    echo "the submodules are not checked out (the job's submodule steps come first)" >&2
    exit 2
}
for tool in docker make python3 curl; do
    command -v "$tool" > /dev/null || { echo "$tool is not on PATH: the job's runner provides it" >&2; exit 2; }
done
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'

cleanup() {
    local c
    for c in $(docker ps -aq --filter name=keycloak-rs-provsuite-); do
        docker rm -f -v "$c" > /dev/null 2>&1 || true
    done
    docker image rm -f "$IMAGE" > /dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

# IMAGE_SOURCE empty: the image carries no label of the checkout's remote.
make image IMAGE="$IMAGE" IMAGE_SOURCE=

providers-suite/run.py fetch
runlog=$(mktemp)
{ make providers-suite PROVIDERS_TARGET=oracle IMAGE="$IMAGE" && make providers-suite PROVIDERS_TARGET=rs IMAGE="$IMAGE"; } \
    > >(tee "$runlog") 2>&1 &
suite=$!
ci_bound_start 2400
while kill -0 "$suite" 2> /dev/null; do
    if ci_bound_expired; then
        ci_bound_giveup "$suite" "$runlog"
        exit 124
    fi
    sleep 5
done
wait "$suite"
sleep 1 # the log's tee drains
exec make providers-suite-gate PROVIDERS_TARGET=rs

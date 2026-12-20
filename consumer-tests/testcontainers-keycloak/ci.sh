#!/usr/bin/env bash
# The `consumer-testcontainers` CI job: testcontainers-keycloak 4.1.1's own suite, unmodified, against the
# keycloak-rs image built from this checkout, gated on consumer-tests/testcontainers-keycloak/expected-failures.txt.
#
#   bash consumer-tests/testcontainers-keycloak/ci.sh     from the repository root, on a runner with Docker, make,
#                                                         Python 3, JDK 21 and Maven (the GitHub-hosted ubuntu-24.04 with
#                                                         no job container), submodules checked out
#
# Testcontainers needs a Docker daemon, and the suite's TLS tests check the server's certificate against the host name
# Testcontainers reaches the container at: their certificates name localhost and 127.0.0.1 only. The suite runs on the
# runner itself, whose daemon publishes every container's port on 127.0.0.1, with TESTCONTAINERS_HOST_OVERRIDE=localhost,
# the address a developer's machine gives.
#
# The VM is the job's alone and is discarded with it; what this starts is still removed at exit, as defence:
# - the image, built by `make image` under a fixed tag, removed at exit; the oracle image the Dockerfile builds `FROM`
#   stays.
# - the Keycloak containers the suite starts: Testcontainers' Ryuk removes them when the JVM's connection to it closes.
#   The suite's containers carry no memory limit (testcontainers-keycloak sets none and the suite runs unmodified);
#   keycloak-rs's server is small, and one runs at a time.
#
# MAVEN_ARGS (Maven 3.9) points every Maven run, the classpath one in run.sh included, at target/consumer-m2, the
# directory the job caches: the suite's dependencies are pinned with it, so a warm run downloads nothing.
# A download that fails (Central answers runners 429) is retried through a mirror (run.sh's mvn_retry).
set -euo pipefail

# shellcheck source=ci/lib/bounded.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../../ci/lib/bounded.sh"

IMAGE=${IMAGE:-keycloak-rs-ci:testcontainers}

[[ -e upstream/keycloak/.git && -e crates/h2-rs/.git ]] || {
    echo "the submodules are not checked out (the job's submodule steps come first)" >&2
    exit 2
}
for tool in docker make python3 mvn; do
    command -v "$tool" > /dev/null || { echo "$tool is not on PATH: the job's runner provides it" >&2; exit 2; }
done
docker version --format 'docker client {{.Client.Version}}, daemon {{.Server.Version}} ({{.Server.Arch}})'

cleanup() {
    docker image rm -f "$IMAGE" > /dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

# IMAGE_SOURCE empty: the image carries no label of the checkout's remote.
make image IMAGE="$IMAGE" IMAGE_SOURCE=

# The image's `Created` must be fresh. A build whose layers all come from the daemon's cache keeps the `Created` of its
# last cached step, so the image can be older than 12 h the moment it is built. `withNightly()`
# (shouldReturnServerInfoNightly) sets an age-based pull policy of 12 h: it pulls an older image, and a local-only tag
# fails with "Can't get Docker image". One RUN whose cache key is this run's time adds an empty layer on top and stamps
# the image with the current time.
printf 'FROM %s\nARG RESTAMP\nRUN echo "$RESTAMP" > /dev/null\n' "$IMAGE" |
    docker build -q --build-arg RESTAMP="$(date +%s%N)" -t "$IMAGE" - > /dev/null
echo "image $IMAGE created $(docker image inspect -f '{{.Created}}' "$IMAGE") (now $(date -u +%FT%TZ))"

export TESTCONTAINERS_HOST_OVERRIDE=localhost
export MAVEN_ARGS="${MAVEN_ARGS:+$MAVEN_ARGS }-Dmaven.repo.local=$PWD/target/consumer-m2"
# A failing test is not a failing run (run.sh's Maven ignores test failures); a non-zero exit is a broken run.
runlog=$(mktemp)
IMAGE=$IMAGE consumer-tests/run.sh testcontainers-keycloak rs all > >(tee "$runlog") 2>&1 &
suite=$!
ci_bound_start 3600
while kill -0 "$suite" 2> /dev/null; do
    if ci_bound_expired; then
        ci_bound_giveup "$suite" "$runlog"
        exit 124
    fi
    sleep 5
done
wait "$suite"
sleep 1 # the log's tee drains
consumer-tests/results.py failures testcontainers-keycloak/rs || true
exec consumer-tests/results.py gate testcontainers-keycloak/rs \
    consumer-tests/testcontainers-keycloak/expected-failures.txt

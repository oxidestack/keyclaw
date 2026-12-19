#!/usr/bin/env bash
# testcontainers-keycloak's own test suite (dasniko/testcontainers-keycloak v4.1.1), unmodified, against one Keycloak
# image: the oracle or keycloak-rs.
#
#   [TESTS=<surefire -Dtest pattern>] consumer-tests/testcontainers-keycloak/run.sh <label> <image>
#     e.g. run.sh oracle quay.io/keycloak/keycloak:26.5.3; run.sh rs keycloak-rs:26.5.3
#
# The suite is cloned at its release tag into .suite/ (once) and run with its own `mvn test`. The image is swapped by
# a Testcontainers ImageNameSubstitutor (swap/keycloakrs/ImageSwap.java) on the test classpath, named through
# TESTCONTAINERS_IMAGE_SUBSTITUTOR; the pull policy is Testcontainers' default (swap/keycloakrs/LocalFirstPullPolicy.java)
# so a local image is not fetched from a registry. skips.txt is excluded on every target. JUnit's parallel mode is
# switched off so one Keycloak container runs at a time on the shared Docker host. Testcontainers' Ryuk removes
# every container when the JVM exits. Per-test results: target/<label>/surefire-reports, read by results.py.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SUITE_REPO=https://github.com/dasniko/testcontainers-keycloak.git
SUITE_TAG=v4.1.1
SUITE_COMMIT=64f91fde5044f6a95c8b28b2c25a824bc651c6c5

label=${1:?usage: run.sh <label> <image>}
image=${2:?usage: run.sh <label> <image>}
suite=$HERE/.suite
out=$HERE/target/$label

docker image inspect "$image" > /dev/null || { echo "image $image is not local" >&2; exit 2; }

if [ ! -d "$suite/.git" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$SUITE_TAG" "$SUITE_REPO" "$suite"
fi
[ "$(git -C "$suite" rev-parse HEAD)" = "$SUITE_COMMIT" ] || { echo "$suite is not at $SUITE_COMMIT" >&2; exit 2; }
git -C "$suite" diff --quiet HEAD || { echo "$suite has local changes; the suite runs unmodified" >&2; exit 2; }

# The swap classes, compiled against the suite's own Testcontainers.
mkdir -p "$HERE/target/swap-classes"
(cd "$suite" && mvn -q -B dependency:build-classpath -Dmdep.includeScope=test \
    -Dmdep.outputFile="$HERE/target/suite.classpath")
javac --release 11 -cp "$(cat "$HERE/target/suite.classpath")" -d "$HERE/target/swap-classes" \
    "$HERE"/swap/keycloakrs/*.java

# skips.txt -> surefire's -Dtest exclusions: `!Class` or `!Class#method`.
excludes=$(grep -v '^#' "$HERE/skips.txt" | sed -e '/^ *$/d' -e 's/ · .*//' -e 's/^/!/' | paste -sd, -)
# TESTS=<surefire -Dtest pattern> runs only those (e.g. a rerun of startup timeouts on a loaded host).
excludes=${TESTS:-$excludes}

if [ -z "${DOCKER_HOST:-}" ]; then
    DOCKER_HOST=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
    export DOCKER_HOST
fi
export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE:-/var/run/docker.sock}
export KEYCLOAK_CONSUMER_IMAGE=$image
export TESTCONTAINERS_IMAGE_SUBSTITUTOR=keycloakrs.ImageSwap
export TESTCONTAINERS_PULL_POLICY=keycloakrs.LocalFirstPullPolicy

rm -rf "$suite/target/surefire-reports" "$out"
mkdir -p "$out"
set +e
(cd "$suite" && mvn -B test \
    -Dtest="$excludes" -Dsurefire.failIfNoSpecifiedTests=false \
    -Dmaven.test.additionalClasspath="$HERE/target/swap-classes" \
    -Djunit.jupiter.execution.parallel.enabled=false \
    -Dmaven.test.failure.ignore=true) > "$out/mvn.log" 2>&1
code=$?
set -e
cp -R "$suite/target/surefire-reports" "$out/" 2> /dev/null || true
grep -E 'Tests run:|BUILD|ERROR\]' "$out/mvn.log" | tail -15
echo "mvn exit $code; reports in $out/surefire-reports"
exit $code

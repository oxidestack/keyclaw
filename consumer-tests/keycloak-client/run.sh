#!/usr/bin/env bash
# keycloak-client's admin-client tests (keycloak/keycloak-client 26.0.12, `testsuite/admin-client-tests`), unmodified,
# against one Keycloak image: the oracle or keycloak-rs.
#
#   [TESTS=<surefire -Dtest pattern>] consumer-tests/keycloak-client/run.sh <label> <image>
#     e.g. run.sh oracle quay.io/keycloak/keycloak:26.5.3; run.sh rs keycloak-rs:26.5.3
#
# The suite is cloned at its release tag into .suite/keycloak-client (once) and built as its CI builds it (`mvn clean install
# -DskipTests`, which also packages testsuite/providers' keycloak-client-testsuite-providers.jar), then the tests run as
# its CI's `admin-client-tests` job runs them: `mvn -f testsuite/admin-client-tests/pom.xml test
# -Dkeycloak.version.docker.image=<tag>`. The suite's framework starts one server per JVM through testcontainers-keycloak
# (`KeycloakContainersServerProvider`: `quay.io/keycloak/keycloak:<tag>`, useTls(), that providers JAR in providers/,
# `--features=scripts`). The image is swapped by the Testcontainers ImageNameSubstitutor of testcontainers-keycloak's
# runner (../testcontainers-keycloak/swap, compiled here against this suite's Testcontainers), named through
# TESTCONTAINERS_IMAGE_SUBSTITUTOR. testcontainers-keycloak 4.2.0 (this suite's) pins its own pull policy,
# PullPolicy.ageBased(1 day), which re-pulls any image created more than a day ago and so cannot run a local-only image
# such as keycloak-rs:26.5.3; the target is therefore run as a fresh copy, `docker commit` of a never-started container of
# it (same filesystem and config, a new creation time), named $CONSUMER_NAME-kc-<label>:run (default
# keycloak-rs-consumer) and removed on exit. Both targets go through the copy, so neither is fetched from a registry.
# skips.txt is excluded on every target. Testcontainers' Ryuk removes the container when the JVM exits. Per-test
# results: target/<label>/surefire-reports, read by consumer-tests/results.py.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SWAP=$(cd "$HERE/../testcontainers-keycloak/swap" && pwd)
SUITE_REPO=https://github.com/keycloak/keycloak-client.git
SUITE_TAG=26.0.12
SUITE_COMMIT=c361b7f0b3f503ac56a8fccf615b937f881f31ec
# The tag the suite asks for; ImageSwap replaces the whole name with the target image.
SERVER_TAG=26.5.3

label=${1:?usage: run.sh <label> <image>}
image=${2:?usage: run.sh <label> <image>}
# The checkout is named keycloak-client: the framework finds the providers JAR from user.dir's last "keycloak-client"
# path segment (TestEnvironment.getProjectRootDir).
suite=$HERE/.suite/keycloak-client
tests=$suite/testsuite/admin-client-tests
out=$HERE/target/$label

docker image inspect "$image" > /dev/null || { echo "image $image is not local" >&2; exit 2; }

if [ ! -d "$suite/.git" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$SUITE_TAG" "$SUITE_REPO" "$suite"
fi
[ "$(git -C "$suite" rev-parse HEAD)" = "$SUITE_COMMIT" ] || { echo "$suite is not at $SUITE_COMMIT" >&2; exit 2; }
git -C "$suite" diff --quiet HEAD || { echo "$suite has local changes; the suite runs unmodified" >&2; exit 2; }

mkdir -p "$HERE/target"
# The client libraries, the test framework and the providers JAR, once per commit.
if [ "$(cat "$HERE/target/.built" 2> /dev/null)" != "$SUITE_COMMIT" ]; then
    (cd "$suite" && mvn -B clean install -DskipTests=true) > "$HERE/target/build.log" 2>&1 \
        || { echo "suite build failed; see $HERE/target/build.log" >&2; exit 2; }
    echo "$SUITE_COMMIT" > "$HERE/target/.built"
fi

# The swap classes, compiled against the suite's own Testcontainers.
mkdir -p "$HERE/target/swap-classes"
(cd "$tests" && mvn -q -B dependency:build-classpath -Dmdep.includeScope=test \
    -Dmdep.outputFile="$HERE/target/suite.classpath")
javac --release 11 -cp "$(cat "$HERE/target/suite.classpath")" -d "$HERE/target/swap-classes" "$SWAP"/keycloakrs/*.java

# skips.txt -> surefire's -Dtest exclusions: `!Class` or `!Class#method`.
excludes=$({ grep -v '^#' "$HERE/skips.txt" || true; } | sed -e '/^ *$/d' -e 's/ · .*//' -e 's/^/!/' | paste -sd, -)
# TESTS=<surefire -Dtest pattern> runs only those (a tranche, or a rerun of startup timeouts on a loaded host).
selection=${TESTS:-$excludes}
selection=${selection:-*Test}

if [ -z "${DOCKER_HOST:-}" ]; then
    DOCKER_HOST=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
    export DOCKER_HOST
fi
export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE:-/var/run/docker.sock}
copy=${CONSUMER_NAME:-keycloak-rs-consumer}-kc-$label
cleanup() {
    docker rm -f -v "$copy" > /dev/null 2>&1 || true
    docker rmi "$copy:run" > /dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
docker create --name "$copy" "$image" > /dev/null
docker commit "$copy" "$copy:run" > /dev/null
docker rm -v "$copy" > /dev/null
export KEYCLOAK_CONSUMER_IMAGE=$copy:run
export TESTCONTAINERS_IMAGE_SUBSTITUTOR=keycloakrs.ImageSwap
export TESTCONTAINERS_PULL_POLICY=keycloakrs.LocalFirstPullPolicy

rm -rf "$tests/target/surefire-reports" "$out"
mkdir -p "$out"
set +e
(cd "$tests" && mvn -B test \
    -Dkeycloak.version.docker.image="$SERVER_TAG" \
    -Dtest="$selection" -Dsurefire.failIfNoSpecifiedTests=false \
    -Dmaven.test.additionalClasspath="$HERE/target/swap-classes" \
    -Dmaven.test.failure.ignore=true) > "$out/mvn.log" 2>&1
code=$?
set -e
cp -R "$tests/target/surefire-reports" "$out/" 2> /dev/null || true
grep -E 'Tests run:|BUILD|ERROR\]' "$out/mvn.log" | tail -15
echo "mvn exit $code; reports in $out/surefire-reports"
exit $code

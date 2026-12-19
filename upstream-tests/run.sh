#!/usr/bin/env bash
# Runs upstream's new-framework suite (keycloak-tests-base 26.5.3, unmodified) against one target.
#
#   upstream-tests/run.sh TARGET [TRANCHE]
#
# TARGET:
#   oracle-distribution  upstream's own way: kc.test.server=distribution (the keycloak-quarkus-dist zip from Maven)
#   oracle-rs            our `rs` supplier running /opt/keycloak copied out of $ORACLE_IMAGE (the oracle image)
#   rs                   our `rs` supplier running /opt/keycloak copied out of $IMAGE (keycloak-rs's image)
# TRANCHE: a file name under new-framework/tranches/ without .txt (default smoke). CLASSES=<patterns,...> overrides
# the tranche (surefire -Dtest syntax, e.g. org/keycloak/tests/keys/GeneratedHmacKeyProviderTest).
#
# The run happens in a throwaway container (its own network namespace): the framework hard-codes localhost:8080, 8443
# and 9000, which the host may not have free. The Maven repository lives in the docker volume $M2_VOLUME, the two
# Keycloak homes in $HOMES_VOLUME; reports land in new-framework/target/<TARGET>/surefire-reports and one log per server
# start in new-framework/target/<TARGET>/server-logs. Compare targets with upstream-tests/results.py.
#
# RUNNER=local runs Maven in this shell instead, with no Docker at all (CI: a job container has no Docker socket;
# upstream-tests/ci.sh). It needs mvn and a JDK 21 on PATH and free ports 8080, 8443 and 9000, and for oracle-rs and
# rs a Keycloak home directory in TARGET_HOME (upstream-tests/rs-home.sh assembles keycloak-rs's).
#
# Exit code: the POM sets maven.test.failure.ignore so every class reports, so Maven alone ends in BUILD
# SUCCESS on failed tests. After Maven, `results.py gate TARGET` reads the reports: the exit code is 0 only when Maven
# succeeded and every test passed or was skipped, 1 when a test failed or errored or none ran, Maven's own code when
# Maven failed (build or harness failure) and the gate did not.
set -euo pipefail

TARGET=${1:?usage: run.sh oracle-distribution|oracle-rs|rs [TRANCHE]}
TRANCHE=${2:-smoke}
ORACLE_IMAGE=${ORACLE_IMAGE:-quay.io/keycloak/keycloak:26.5.3}
IMAGE=${IMAGE:-keycloak-rs:26.5.3}
MAVEN_IMAGE=${MAVEN_IMAGE:-maven:3.9-eclipse-temurin-21}
M2_VOLUME=${M2_VOLUME:-keycloak-rs-upstream-m2}
HOMES_VOLUME=${HOMES_VOLUME:-keycloak-rs-upstream-homes}
# Seconds a server may take to become ready, on every target (upstream's default is 120; raise it on a loaded host).
START_TIMEOUT=${START_TIMEOUT:-120}
# Extra Maven arguments, e.g. MVN_ARGS=-DrunSkipped=feature
MVN_ARGS=${MVN_ARGS:-}
RUNNER=${RUNNER:-docker}

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
MODULE=$HERE/new-framework

if [[ -n "${CLASSES:-}" ]]; then
    TESTS=$CLASSES
else
    file=$MODULE/tranches/$TRANCHE.txt
    [[ -f $file ]] || { echo "no tranche $file" >&2; exit 2; }
    TESTS=$(grep -v '^\s*#' "$file" | grep -v '^\s*$' | paste -sd, -)
fi

# Copies /opt/keycloak out of IMAGE into the homes volume as NAME, unless the copy is from the same image id.
ensure_home() {
    local name=$1 image=$2 id
    id=$(docker image inspect --format '{{.Id}}' "$image")
    docker volume create "$HOMES_VOLUME" >/dev/null
    docker run --rm --user 0 --entrypoint /bin/bash -v "$HOMES_VOLUME":/homes "$image" -c "
        set -e
        if [ \"\$(cat /homes/$name.image 2>/dev/null)\" != '$id' ]; then
            rm -rf /homes/$name /homes/$name.image
            cp -a /opt/keycloak /homes/$name
            echo '$id' > /homes/$name.image
        fi"
    echo "home $name: /opt/keycloak of $image ($id)" >&2
}

case $RUNNER in
    docker) repo=/repo ;;
    local) repo=$REPO ;;
    *) echo "unknown RUNNER $RUNNER (docker or local)" >&2; exit 2 ;;
esac
# The home of an oracle-rs or rs target: copied out of its image into the homes volume, or TARGET_HOME as given.
target_home() {
    if [[ $RUNNER == local ]]; then
        [[ -x ${TARGET_HOME:-}/bin/kc.sh ]] || { echo "RUNNER=local needs TARGET_HOME=<Keycloak home with bin/kc.sh>" >&2; exit 2; }
        (cd "$TARGET_HOME" && pwd)
    else
        ensure_home "$1" "$2"
        echo "/homes/$1"
    fi
}

env_args=()
case $TARGET in
    oracle-distribution)
        env_args+=(-e KC_TEST_SERVER=distribution)
        ;;
    oracle-rs)
        home=$(target_home oracle "$ORACLE_IMAGE")
        env_args+=(-e KC_TEST_SERVER=rs -e "KC_TEST_SERVER_HOME=$home")
        ;;
    rs)
        home=$(target_home rs "$IMAGE")
        env_args+=(-e KC_TEST_SERVER=rs -e "KC_TEST_SERVER_HOME=$home")
        ;;
    *)
        echo "unknown target $TARGET" >&2; exit 2 ;;
esac
if [[ $TARGET != oracle-distribution ]]; then
    env_args+=(-e KC_TEST_SERVER_WORK=/tmp/kc-rs-tests/home
               -e "KC_TEST_SERVER_LOGS=$repo/upstream-tests/new-framework/target/$TARGET/server-logs")
fi

name=keycloak-rs-upstream-$TARGET-$$
# The previous run's reports and server logs are kept once, as *.previous. KEEP_REPORTS=1 leaves them in place instead,
# so a tranche run in batches (CLASSES=… one call per batch) accumulates one report directory: surefire
# rewrites only the TEST-*.xml of the classes it runs.
if [[ ${KEEP_REPORTS:-} != 1 ]]; then
    for d in surefire-reports server-logs; do
        rm -rf "$MODULE/target/$TARGET/$d.previous"
        if [[ -d $MODULE/target/$TARGET/$d ]]; then mv "$MODULE/target/$TARGET/$d" "$MODULE/target/$TARGET/$d.previous"; fi
    done
fi
echo "target $TARGET, tranche ${CLASSES:+(CLASSES) }$TRANCHE: $TESTS" >&2
mvn_cmd=(mvn -B test "-Dtarget=$TARGET" "-Dtest=$TESTS" "-DstartTimeout=$START_TIMEOUT" -Dsurefire.failIfNoSpecifiedTests=false)
status=0
if [[ $RUNNER == local ]]; then
    # The container's `-e NAME=value` pairs become this Maven's environment.
    vars=()
    for ((i = 1; i < ${#env_args[@]}; i += 2)); do vars+=("${env_args[i]}"); done
    # shellcheck disable=SC2086 # MVN_ARGS is a word list, as in the docker branch
    (cd "$MODULE" && env "${vars[@]}" "${mvn_cmd[@]}" $MVN_ARGS) || status=$?
else
    trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
    docker volume create "$M2_VOLUME" >/dev/null
    # shellcheck disable=SC2086 # MVN_ARGS is a word list
    docker run --rm --name "$name" \
        -v "$M2_VOLUME":/root/.m2 -v "$HOMES_VOLUME":/homes:ro -v "$REPO":/repo \
        "${env_args[@]}" -w /repo/upstream-tests/new-framework "$MAVEN_IMAGE" \
        "${mvn_cmd[@]}" $MVN_ARGS || status=$?
fi
gate=0
python3 "$HERE/results.py" gate "$TARGET" >&2 || gate=$?
echo "maven exit $status, gate exit $gate" >&2
if ((gate != 0)); then exit "$gate"; fi
exit "$status"

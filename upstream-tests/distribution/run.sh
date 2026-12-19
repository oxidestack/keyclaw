#!/usr/bin/env bash
# Runs upstream's distribution tests (quarkus/tests/integration 26.5.3, tranche T5; unmodified) against one target
#
#   upstream-tests/distribution/run.sh TARGET [TRANCHE]
#
# TARGET:
#   oracle-distribution  upstream's own way: RawKeycloakDistribution unpacks the keycloak-quarkus-dist zip from Maven
#   oracle-rs            the same harness unpacking a zip of /opt/keycloak copied out of $ORACLE_IMAGE (the oracle image)
#   rs                   the same harness unpacking a zip of /opt/keycloak copied out of $IMAGE (keycloak-rs's image)
# TRANCHE: a file name under tranches/ without .txt (default smoke). CLASSES=<patterns,...> overrides the tranche's
# selection (surefire -Dtest syntax, e.g. org/keycloak/it/cli/dist/HelpCommandDistTest) but not its Maven arguments or
# docker socket: they come from the TRANCHE argument when given, otherwise from the tranches/ file that
# lists the class (every CLASSES entry equal to one of its lines), else the one whose classes share its package
# (storage-dist.txt does not list the amd64-only MssqlDistTest, which belongs with it); several candidates or none:
# no tranche arguments, as before.
#
# The upstream module's src/ is copied verbatim to target/<TARGET>/quarkus/tests/integration, which is the tests'
# working directory; for oracle-rs and rs the target's zip lands at target/<TARGET>/quarkus/dist/target/keycloak-<v>.zip,
# the path RawKeycloakDistribution prefers over the Maven artifact (see pom.xml). The run happens in a throwaway
# container (its own network namespace: the tests hard-code localhost:8080, 8443 and 9000). The Maven repository lives
# in the docker volume $M2_VOLUME, the copied homes in $HOMES_VOLUME (shared with ../run.sh: same layout, same
# image-id check). Reports land in target/<TARGET>/surefire-reports; compare targets with
# `upstream-tests/results.py tally distribution/oracle-distribution distribution/rs`.
#
# RUNNER=local runs Maven in this shell instead, with no Docker at all (CI: a job container has no Docker socket;
# upstream-tests/ci.sh). It needs mvn and a JDK 21 (with `jar`) on PATH and free ports 8080, 8443 and 9000, and for
# oracle-rs and rs a Keycloak home directory in TARGET_HOME (upstream-tests/rs-home.sh assembles keycloak-rs's).
#
# A tranche file may set Maven arguments with a `# mvn-args:` comment line (cli-dist.txt: -DreuseForks=false, a fresh JVM per
# class, because ManagementHttpsDistTest leaves RestAssured's static config on followRedirects(false) and turns
# OpenApiDistTest#testOpenApiUiEndpointEnabled red).
#
# A tranche file may also carry a `# needs-docker: yes` comment line (tranches/storage-dist.txt): the
# tranche's tests start sibling containers with testcontainers (the database classes), so for that tranche only the
# host's Docker socket is mounted into the Maven container. Testcontainers inside a container addresses a mapped port
# through the bridge gateway; set TESTCONTAINERS_HOST_OVERRIDE=<host> when the gateway does not forward (Docker Desktop:
# host.docker.internal). Ryuk (testcontainers' reaper, kept on) removes the databases when the JVM ends or dies;
# afterwards the trap waits for it and removes only what it left behind, named by the difference in container ids.
#
# Exit code: the POM sets maven.test.failure.ignore so every class reports, so Maven alone ends in BUILD
# SUCCESS on failed tests. After Maven, `results.py gate distribution/TARGET` reads the reports: the exit code is 0 only
# when Maven succeeded and every test passed or was skipped, 1 when a test failed or errored or none ran or every test skipped (nothing was verified), Maven's own
# code when Maven failed (build or harness failure) and the gate did not.
set -euo pipefail

TARGET=${1:?usage: run.sh oracle-distribution|oracle-rs|rs [TRANCHE]}
TRANCHE=${2:-smoke}
TRANCHE_GIVEN=${2:+1}
ORACLE_IMAGE=${ORACLE_IMAGE:-quay.io/keycloak/keycloak:26.5.3}
IMAGE=${IMAGE:-keycloak-rs:26.5.3}
MAVEN_IMAGE=${MAVEN_IMAGE:-maven:3.9-eclipse-temurin-21}
M2_VOLUME=${M2_VOLUME:-keycloak-rs-upstream-m2}
HOMES_VOLUME=${HOMES_VOLUME:-keycloak-rs-upstream-homes}
# Seconds a server may take to become ready (RawKeycloakDistribution's default is 120; raise it on a loaded host).
START_TIMEOUT=${START_TIMEOUT:-120}
# Extra Maven arguments, e.g. MVN_ARGS=-DrunSkipped=feature
MVN_ARGS=${MVN_ARGS:-}
RUNNER=${RUNNER:-docker}
DOCKER_SOCKET=${DOCKER_SOCKET:-}
VERSION=26.5.3

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
UPSTREAM=$REPO/upstream/keycloak/quarkus/tests/integration
WORK=$HERE/target/$TARGET

file=
if [[ -n "${CLASSES:-}" ]]; then
    TESTS=$CLASSES
    if [[ -n $TRANCHE_GIVEN ]]; then
        file=$HERE/tranches/$TRANCHE.txt
        [[ -f $file ]] || { echo "no tranche $file" >&2; exit 2; }
    else
        # The tranche that lists a class carries the arguments it needs (-Ptest-database, the Docker socket).
        # A class a tranche lists decides first; one it does not list (storage-dist.txt leaves out the amd64-only
        # MssqlDistTest) goes with the tranche of its package. Several candidates: none is chosen, as before.
        IFS=, read -ra wanted <<<"$CLASSES"
        for how in exact package; do
            listed=()
            for candidate in "$HERE"/tranches/*.txt; do
                lines=$(grep -v '^\s*#' "$candidate" | grep -v '^\s*$' || true)
                all=1
                for entry in "${wanted[@]}"; do
                    if [[ $how == exact ]]; then needle=$entry; else needle="${entry%/*}/"; fi
                    if [[ $how == exact ]]; then
                        grep -Fxq -- "$needle" <<<"$lines" || { all=0; break; }
                    else
                        grep -Fq -- "$needle" <<<"$lines" || { all=0; break; }
                    fi
                done
                if ((all)); then listed+=("$candidate"); fi
            done
            ((${#listed[@]} > 0)) && break
        done
        if ((${#listed[@]} > 1)); then
            echo "run.sh: CLASSES matches several tranches ($(basename -a "${listed[@]}" | paste -sd' ' -)): none of their arguments applied; name one as TRANCHE" >&2
        elif ((${#listed[@]} == 1)); then
            file=${listed[0]}; TRANCHE=$(basename "$file" .txt)
        fi
    fi
else
    file=$HERE/tranches/$TRANCHE.txt
    [[ -f $file ]] || { echo "no tranche $file" >&2; exit 2; }
    TESTS=$(grep -v '^\s*#' "$file" | grep -v '^\s*$' | paste -sd, -)
fi
if [[ -n $file ]]; then
    # A tranche file may carry `# mvn-args: <arguments>` lines: Maven arguments the tranche needs.
    tranche_args=$(sed -n "s/^[[:space:]]*#[[:space:]]*mvn-args:[[:space:]]*//p" "$file" | paste -sd' ' -)
    MVN_ARGS="${tranche_args:+$tranche_args }$MVN_ARGS"
    if grep -Eq '^[[:space:]]*#[[:space:]]*needs-docker:[[:space:]]*yes' "$file"; then DOCKER_SOCKET=1; fi
fi
[[ -d $UPSTREAM/src ]] || { echo "$UPSTREAM is not checked out (git submodule update --init)" >&2; exit 2; }

# Copies /opt/keycloak out of IMAGE into the homes volume as NAME, unless the copy is from the same image id
# (the same function as ../run.sh's).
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
    docker | local) ;;
    *) echo "unknown RUNNER $RUNNER (docker or local)" >&2; exit 2 ;;
esac
home=
case $TARGET in
    oracle-distribution) ;;
    oracle-rs) home=oracle ;;
    rs) home=rs ;;
    *) echo "unknown target $TARGET" >&2; exit 2 ;;
esac
if [[ -n $home && $RUNNER == docker ]]; then
    image=$IMAGE; [[ $home == oracle ]] && image=$ORACLE_IMAGE
    ensure_home "$home" "$image"
elif [[ -n $home ]]; then
    [[ -x ${TARGET_HOME:-}/bin/kc.sh ]] || { echo "RUNNER=local needs TARGET_HOME=<Keycloak home with bin/kc.sh>" >&2; exit 2; }
fi

# On a Linux Docker host the Maven container runs as root and writes target/<TARGET> as root. run.sh hands it back to
# the invoking user (chown in a root container) before the cleanup below and again when it ends, so the next run's
# `rm -rf` and an unprivileged cleanup work without sudo (the same as../old-suite/run.sh).
# Docker Desktop and other macOS Docker VMs map file owners already, so only Linux as non-root needs it.
OWNER=$(id -u):$(id -g)
reclaim() {
    [[ $RUNNER == docker && $(uname -s) == Linux && $(id -u) != 0 && -d $HERE/target ]] || return 0
    docker run --rm --user 0 --entrypoint chown -v "$HERE/target":/target "$MAVEN_IMAGE" -R "$OWNER" /target \
        || echo "run.sh: could not hand $HERE/target back to $OWNER" >&2
}
reclaim

# A fresh verbatim copy of upstream's module sources: ApprovalTests writes .received files into it, and tests write
# below its target/. The previous run's reports are kept once, as surefire-reports.previous.
rm -rf "$WORK/quarkus" "$WORK/surefire-reports.previous"
if [[ -d $WORK/surefire-reports ]]; then mv "$WORK/surefire-reports" "$WORK/surefire-reports.previous"; fi
mkdir -p "$WORK/quarkus/tests/integration"
cp -R "$UPSTREAM/src" "$WORK/quarkus/tests/integration/src"

# For oracle-rs and rs: zip the copied home as keycloak-<v>/ where upstream's reactor has its dist zip. Built inside
# the container (from the homes volume, so the host filesystem never holds the tree); jar writes a plain zip.
# Locally the home is TARGET_HOME and the paths are the checkout's own.
repo=/repo source=/homes/$home
if [[ $RUNNER == local ]]; then repo=$REPO; source=$(cd "${TARGET_HOME:-.}" && pwd); fi
zip_cmd=:
if [[ -n $home ]]; then
    dist=$repo/upstream-tests/distribution/target/$TARGET/quarkus/dist/target
    staging=$(mktemp -u /tmp/kc-rs-dist.XXXXXX)
    zip_cmd="mkdir -p $dist $staging && cp -a $source $staging/keycloak-$VERSION \
        && (cd $staging && jar --create --no-manifest --file $dist/keycloak-$VERSION.zip keycloak-$VERSION) \
        && rm -rf $staging && echo 'dist zip: $source as keycloak-$VERSION.zip' >&2"
fi
mvn_cmd="mvn -B test -Dtarget=$TARGET '-Dtest=$TESTS' -DstartTimeout=$START_TIMEOUT -Dsurefire.failIfNoSpecifiedTests=false $MVN_ARGS"

name=keycloak-rs-upstream-dist-$TARGET-$$
echo "target $TARGET, tranche ${CLASSES:+(CLASSES) }${file:+$TRANCHE}: $TESTS" >&2
status=0
if [[ $RUNNER == local ]]; then
    (cd "$HERE" && bash -c "set -e; $zip_cmd; exec $mvn_cmd") || status=$?
else
    sock_args=()
    labelled_before=
    if [[ -n $DOCKER_SOCKET ]]; then
        sock_args=(-v /var/run/docker.sock:/var/run/docker.sock)
        [[ -n ${TESTCONTAINERS_HOST_OVERRIDE:-} ]] && sock_args+=(-e "TESTCONTAINERS_HOST_OVERRIDE=$TESTCONTAINERS_HOST_OVERRIDE")
        labelled_before=$(docker ps -aq --filter label=org.testcontainers=true | sort)
    fi
    cleanup() {
        docker rm -f "$name" >/dev/null 2>&1 || true
        if [[ -n $DOCKER_SOCKET ]]; then
            sleep "${CLEANUP_WAIT:-20}" # Ryuk reaps ~10 s after the JVM's connection ends
            local left
            left=$(comm -13 <(printf '%s\n' "$labelled_before") <(docker ps -aq --filter label=org.testcontainers=true | sort))
            if [[ -n $left ]]; then
                echo "run.sh: removing testcontainers left behind: $left" >&2
                # shellcheck disable=SC2086
                docker rm -f -v $left >/dev/null 2>&1 || true
            fi
        fi
        reclaim
    }
    trap cleanup EXIT
    docker volume create "$M2_VOLUME" >/dev/null
    docker volume create "$HOMES_VOLUME" >/dev/null
    docker run --rm --name "$name" \
        -v "$M2_VOLUME":/root/.m2 -v "$HOMES_VOLUME":/homes:ro -v "$REPO":/repo ${sock_args[@]+"${sock_args[@]}"} \
        -w /repo/upstream-tests/distribution "$MAVEN_IMAGE" \
        bash -c "set -e; $zip_cmd; exec $mvn_cmd" || status=$?
fi
gate=0
python3 "$HERE/../results.py" gate "distribution/$TARGET" --fail-all-skipped >&2 || gate=$?
echo "maven exit $status, gate exit $gate" >&2
if ((gate != 0)); then exit "$gate"; fi
exit "$status"

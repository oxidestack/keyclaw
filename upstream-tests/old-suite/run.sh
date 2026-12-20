#!/usr/bin/env bash
# Runs upstream's old Arquillian suite (testsuite/integration-arquillian/tests/base 26.5.3, unmodified) against one
# target.
#
#   upstream-tests/old-suite/run.sh TARGET [TRANCHE]
#
# TARGET:
#   oracle-distribution  upstream's own way (-Pauth-server-quarkus): the home is servers/auth-server/quarkus's zip, i.e.
#                        the keycloak-quarkus-dist zip from Maven with the testsuite providers, conf, PKI, themes and
#                        secrets added and `kc.sh build --http-relative-path=/auth` run
#   oracle-rs            the same module's overlay applied to /opt/keycloak copied out of $ORACLE_IMAGE (the oracle image)
#   rs                   the same module's overlay applied to /opt/keycloak copied out of $IMAGE (keycloak-rs's image),
#                        whose `kc.sh build` is keycloak-rs's
# TRANCHE: a file name under tranches/ without .txt (default smoke). CLASSES=<patterns,...> overrides the tranche
# (surefire -Dtest syntax, e.g. org/keycloak/testsuite/organization/admin/OrganizationTest).
#
# No adapter of our own: upstream's auth-server-quarkus container (KeycloakQuarkusServerDeployableContainer) already
# runs `./kc.sh start …` from auth.server.home as a child process, restarts it for deployments and feature toggles and
# waits for /auth/realms/master/; the targets differ only in that home. None of the old suite is on Maven Central, so
# it is built from a copy of the upstream/keycloak submodule (root and testsuite poms, testsuite/{integration-arquillian,
# utils,model}) under target/build: the submodule stays untouched. The build is redone when the submodule's
# commit changes (or REBUILD=1). Everything runs in throwaway containers (own network namespace: the suite hard-codes
# localhost:8180, 8543 and 10090). The Maven repository is the docker volume $M2_VOLUME, or the host directory $M2_DIR
# when that is set (CI caches it between runs). A Maven run that fails on a download (Central answers runners 429) is
# retried, then through Google's mirror of Central (settings-mirror.xml), with aether timeouts and retries.
#
# Reports land in target/<TARGET>/surefire-reports (the previous run's kept once as *.previous), Maven's log in
# target/<TARGET>/mvn.log; compare targets with `upstream-tests/results.py tally old-suite/oracle-distribution old-suite/rs`.
#
# On a Linux Docker host the containers run as root and write target/ as root; run.sh hands target/ back to the user
# who invoked it (chown in a root container) when it starts and when it ends, so the next target's cleanup and an
# unprivileged `rm -rf target` work without sudo. One run at a time: the build tree and its
# surefire-reports are shared by all targets, so run.sh holds target/run.lock and a second run.sh exits 3 while the
# first is alive.
#
# The cli classes (tranche cli) run `sh -c "bin/kcadm.sh …"` and `bin/kcreg.sh` from
# tests/base/target/containers/keycloak-client-tools, which Maven unpacks from keycloak-client-cli-dist (the Java
# JARs) in generate-test-resources. CLIENT_CLI picks what those two paths are:
#   dist  upstream's zip as Maven unpacks it (the default, every target)
#   rs    client-cli-rs's kcadm and kcreg binaries, built for Linux from CLIENT_CLI_SRC (default the
#         crates/client-cli-rs submodule) in $RUST_IMAGE, installed at bin/kcadm.sh and bin/kcreg.sh with bin/client/
#         (the JARs) removed, so nothing can fall back on java. Maven unpacks first (generate-test-resources), the
#         binaries replace the scripts, and the test run skips the unpack (its marker is newer than the release zip);
#         run.sh checks after the run that bin/kcadm.sh is still the binary.
# Either way the tools directory is unpacked afresh each run. Results of a CLIENT_CLI=rs run land in
# target/<TARGET>-cli-rs, so they never overwrite the target's own (dist) results: compare with
# `results.py diff old-suite/oracle-distribution old-suite/rs-cli-rs`.
set -euo pipefail

TARGET=${1:?usage: run.sh oracle-distribution|oracle-rs|rs [TRANCHE]}
TRANCHE=${2:-smoke}
ORACLE_IMAGE=${ORACLE_IMAGE:-quay.io/keycloak/keycloak:26.5.3}
IMAGE=${IMAGE:-keycloak-rs:26.5.3}
MAVEN_IMAGE=${MAVEN_IMAGE:-maven:3.9-eclipse-temurin-21}
M2_VOLUME=${M2_VOLUME:-keycloak-rs-upstream-m2}
# A host directory for Maven's repository instead of the volume (CI: restored and saved by actions/cache).
M2_DIR=${M2_DIR:-}
# Extra Maven arguments for the test run, e.g. MVN_ARGS=-Dauth.server.quarkus.log-level=DEBUG
MVN_ARGS=${MVN_ARGS:-}
NAME_PREFIX=${NAME_PREFIX:-keycloak-rs-old-suite}
CLIENT_CLI=${CLIENT_CLI:-dist}
RUST_IMAGE=${RUST_IMAGE:-rust:1.98.0-bookworm}
# Cargo's home and target directory for the CLIENT_CLI=rs build, kept between runs.
CLI_CARGO_VOLUME=${CLI_CARGO_VOLUME:-keycloak-rs-client-cli-cargo}

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
UP=$REPO/upstream/keycloak
REL=upstream-tests/old-suite
BUILD=$HERE/target/build
ARQ=testsuite/integration-arquillian
BASE=$ARQ/tests/base

if [[ -n "${CLASSES:-}" ]]; then
    TESTS=$CLASSES
else
    file=$HERE/tranches/$TRANCHE.txt
    [[ -f $file ]] || { echo "no tranche $file" >&2; exit 2; }
    TESTS=$(grep -v '^\s*#' "$file" | grep -v '^\s*$' | paste -sd, -)
fi
[[ -f $UP/$BASE/pom.xml ]] || { echo "$UP is not checked out (git submodule update --init)" >&2; exit 2; }
case $TARGET in
    oracle-distribution | oracle-rs | rs) ;;
    *) echo "unknown target $TARGET" >&2; exit 2 ;;
esac
CLIENT_CLI_SRC=${CLIENT_CLI_SRC:-$REPO/crates/client-cli-rs}
case $CLIENT_CLI in
    dist) RESULTS=$TARGET ;;
    rs)
        RESULTS=$TARGET-cli-rs
        [[ -f $CLIENT_CLI_SRC/Cargo.toml ]] || { echo "CLIENT_CLI=rs: no $CLIENT_CLI_SRC/Cargo.toml" \
            "(git submodule update --init crates/client-cli-rs, or CLIENT_CLI_SRC=<client-cli-rs checkout>)" >&2; exit 2; }
        CLIENT_CLI_SRC=$(cd "$CLIENT_CLI_SRC" && pwd)
        ;;
    *) echo "unknown CLIENT_CLI $CLIENT_CLI (dist | rs)" >&2; exit 2 ;;
esac

# One run at a time (the build tree is shared): target/run.lock is a directory, created atomically, holding the owner's
# pid, target and start time; a lock whose owner is gone is taken over.
LOCK=$HERE/target/run.lock
mkdir -p "$HERE/target"
take_lock() {
    mkdir "$LOCK" 2>/dev/null && { printf '%s %s %s\n' "$$" "$TARGET" "$(date -u +%FT%TZ)" > "$LOCK/owner"; return 0; }
    local pid other_target since
    read -r pid other_target since < "$LOCK/owner" 2>/dev/null || true
    if [[ -n ${pid:-} ]] && ps -p "$pid" >/dev/null 2>&1; then
        echo "run.sh: another old-suite run (pid $pid, target $other_target, since $since) holds $LOCK;" \
            "targets share the build tree, so run them one after another (make upstream-old-tests-all does)" >&2
        exit 3
    fi
    if [[ -z ${pid:-} ]]; then
        # Its owner may still be writing the owner file.
        sleep 1
        read -r pid other_target since < "$LOCK/owner" 2>/dev/null || true
        if [[ -n ${pid:-} ]] && ps -p "$pid" >/dev/null 2>&1; then
            echo "run.sh: another old-suite run (pid $pid, target $other_target) holds $LOCK" >&2
            exit 3
        fi
    fi
    echo "run.sh: taking over $LOCK left by pid ${pid:-unknown}, which is gone" >&2
    rm -rf "$LOCK"
    mkdir "$LOCK" || { echo "run.sh: lost $LOCK to another run.sh" >&2; exit 3; }
    printf '%s %s %s\n' "$$" "$TARGET" "$(date -u +%FT%TZ)" > "$LOCK/owner"
}

# The containers below run as root. On a Linux host their files under target/ would stay root-owned, so the next
# run's rm -rf fails for an unprivileged user; reclaim hands target/ back to the invoking user. Docker Desktop and
# Docker VMs on macOS already show container writes as the user's, so nothing is done there, nor when run as root.
OWNER=$(id -u):$(id -g)
reclaim() {
    [[ $(uname -s) == Linux && $(id -u) != 0 ]] || return 0
    docker run --rm --user 0 --entrypoint chown -v "$HERE/target":/target "$MAVEN_IMAGE" -R "$OWNER" /target \
        || echo "run.sh: could not hand $HERE/target back to $OWNER" >&2
}

locked=0
finish() {
    local code=$?
    if [[ $locked == 1 ]]; then
        reclaim
        rm -rf "$LOCK"
    fi
    exit "$code"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
take_lock
locked=1
reclaim

# One Maven attempt, the repository mounted at /repo; $1 is the working directory under target/build. SETTINGS is
# empty or `-s /settings-mirror.xml`.
mvn_once() {
    local dir=$1 name=$NAME_PREFIX-$TARGET-$$ m2
    shift
    if [[ -n $M2_DIR ]]; then
        mkdir -p "$M2_DIR"
        m2=$(cd "$M2_DIR" && pwd)
    else
        docker volume create "$M2_VOLUME" >/dev/null
        m2=$M2_VOLUME
    fi
    # shellcheck disable=SC2086 # SETTINGS is a word list
    docker run --rm --name "$name" -v "$m2":/root/.m2 -v "$REPO":/repo -v "$HERE/settings-mirror.xml":/settings-mirror.xml:ro \
        -w "/repo/$REL/target/build/$dir" "$MAVEN_IMAGE" mvn -B -ntp $SETTINGS \
        -Daether.connector.connectTimeout=20000 -Daether.connector.requestTimeout=60000 \
        -Daether.connector.http.retryHandler.count=5 "$@"
}

# mvn_in DIR ARGS...: up to three attempts, the first on Central, the others on the mirror; only a failure that is a
# failed download is retried, so a failing test is never run twice. Output goes to the caller's stdout/stderr.
mvn_in() {
    local attempt code log
    log=$(mktemp)
    for attempt in 1 2 3; do
        SETTINGS=
        [[ $attempt -gt 1 ]] && SETTINGS="-s /settings-mirror.xml"
        code=0
        mvn_once "$@" 2>&1 | tee "$log" || code=${PIPESTATUS[0]}
        [[ $code -eq 0 ]] && break
        if ! grep -qE 'Could not transfer artifact|Could not resolve dependencies|Failed to read artifact descriptor|status: 429' "$log"; then
            break
        fi
        echo "run.sh: Maven failed on a download (attempt $attempt of 3)$([[ $attempt -lt 3 ]] && echo '; retrying through the mirror')" >&2
        sleep $((attempt * 10))
    done
    rm -f "$log"
    return "$code"
}

# 1. The suite and its unpublished modules, installed into $M2_VOLUME, plus upstream's auth-server-quarkus home.
commit=$(git -C "$UP" rev-parse HEAD)
if [[ ${REBUILD:-} == 1 || "$(cat "$BUILD/.built" 2>/dev/null)" != "$commit" ]]; then
    echo "building the old suite from $UP ($commit)" >&2
    rm -rf "$BUILD"
    mkdir -p "$BUILD/testsuite"
    cp "$UP/pom.xml" "$BUILD/"
    cp "$UP/testsuite/pom.xml" "$BUILD/testsuite/"
    for d in integration-arquillian utils model; do
        rsync -a --exclude target "$UP/testsuite/$d" "$BUILD/testsuite/"
    done
    mvn_in testsuite -q install -DskipTests -Pauth-server-quarkus \
        -pl integration-arquillian/tests/base,integration-arquillian/servers/auth-server/quarkus -am
    echo "$commit" > "$BUILD/.built"
fi

# 2. The home of an oracle-rs or rs target: /opt/keycloak copied out of its image, then servers/auth-server/quarkus's
#    overlay applied to it (generate-resources: testsuite providers and JDBC drivers into providers/; process-resources:
#    conf, PKI, secrets, themes, password blacklists; compile: `kc.sh build --http-relative-path=/auth`).
home_args=()
if [[ $TARGET != oracle-distribution ]]; then
    image=$IMAGE
    [[ $TARGET == oracle-rs ]] && image=$ORACLE_IMAGE
    home=$HERE/target/homes/$TARGET
    rm -rf "$home"
    mkdir -p "$(dirname "$home")"
    docker run --rm --user 0 --entrypoint /bin/bash -v "$REPO":/repo "$image" -c \
        "cp -a /opt/keycloak /repo/$REL/target/homes/$TARGET"
    reclaim # OMIT_JARS below removes files from this home as the invoking user
    echo "home $TARGET: /opt/keycloak of $image ($(docker image inspect --format '{{.Id}}' "$image"))" >&2
    mvn_in "$ARQ/servers/auth-server/quarkus" -q process-resources "-Dauth.server.home=/repo/$REL/target/homes/$TARGET"
    # OMIT_JARS=<file names>: a diagnostic only, never a default. Removes those JARs from the target's providers/
    # before `kc.sh build`, so the rest of the suite can be measured while the target refuses one of upstream's JARs;
    # the run's results then describe a home upstream never uses, and target/<TARGET>/omitted-jars.txt says so.
    rm -f "$HERE/target/$TARGET/omitted-jars.txt"
    for jar in ${OMIT_JARS:-}; do
        [[ -f $home/providers/$jar ]] || { echo "OMIT_JARS: no providers/$jar in $home" >&2; exit 2; }
        rm "$home/providers/$jar"
        mkdir -p "$HERE/target/$TARGET"
        echo "$jar" >> "$HERE/target/$TARGET/omitted-jars.txt"
        echo "WARNING: providers/$jar omitted from the $TARGET home (OMIT_JARS)" >&2
    done
    mvn_in "$ARQ/servers/auth-server/quarkus" antrun:run@ant-generate-default \
        "-Dauth.server.home=/repo/$REL/target/homes/$TARGET"
    home_args=(-Dauth.server.quarkus.skip.unpack=true "-Dauth.server.home=/repo/$REL/target/homes/$TARGET")
fi

# 3. The client tools (the cli classes' bin/kcadm.sh and bin/kcreg.sh), unpacked afresh: removing the directory and the
#    unpack's marker makes Maven unpack keycloak-client-cli-dist again. CLIENT_CLI=rs unpacks first, then puts
#    client-cli-rs's binaries in the scripts' place and removes bin/client/ (the JARs).
# On a Linux host the build of step 1 (and an earlier run's test phase) left root-owned files in the build tree, which
# the rm below cannot remove as the invoking user (the first run on a fresh Linux stand failed here).
reclaim
tools=$BUILD/$BASE/target/containers/keycloak-client-tools
rm -rf "$tools" "$BUILD/$BASE/target/dependency-maven-plugin-markers/"org.keycloak-keycloak-client-cli-dist-*.marker
out=$HERE/target/$RESULTS
mkdir -p "$out"
rm -f "$out/client-cli.txt"
if [[ $CLIENT_CLI == rs ]]; then
    bins=$HERE/target/client-cli-rs
    rm -rf "$bins"
    mkdir -p "$bins"
    docker volume create "$CLI_CARGO_VOLUME" >/dev/null
    echo "building kcadm and kcreg from $CLIENT_CLI_SRC in $RUST_IMAGE" >&2
    docker run --rm --name "$NAME_PREFIX-client-cli-$$" -v "$CLI_CARGO_VOLUME":/cargo -v "$CLIENT_CLI_SRC":/src:ro \
        -v "$bins":/out -e CARGO_HOME=/cargo/home -e CARGO_TARGET_DIR=/cargo/target -w /src "$RUST_IMAGE" \
        sh -c 'cargo build --locked --release --bins && cp /cargo/target/release/kcadm /cargo/target/release/kcreg /out/'
    # shellcheck disable=SC2086 # MVN_ARGS is a word list
    mvn_in "$BASE" -q generate-test-resources -Pauth-server-quarkus ${home_args[@]+"${home_args[@]}"} $MVN_ARGS
    [[ -f $tools/bin/kcadm.sh && -f $tools/bin/kcreg.sh ]] \
        || { echo "generate-test-resources left no $tools/bin/kcadm.sh or kcreg.sh" >&2; exit 2; }
    # Maven's container unpacked the tools as root; on a Linux host the rm below needs them handed back first (the first
    # public CI run's CLIENT_CLI=rs runs died here with "Permission denied", and exit 1 read as failing tests).
    reclaim
    rm -rf "$tools/bin/client"
    install -m 755 "$bins/kcadm" "$tools/bin/kcadm.sh"
    install -m 755 "$bins/kcreg" "$tools/bin/kcreg.sh"
    { echo "client-cli-rs $(git -C "$CLIENT_CLI_SRC" describe --always --dirty 2>/dev/null || echo unknown) from $CLIENT_CLI_SRC"
      echo "built in $RUST_IMAGE: bin/kcadm.sh and bin/kcreg.sh are its kcadm and kcreg; bin/client/ removed"; } \
        | tee "$out/client-cli.txt" >&2
fi

# 4. The tests. Reports are copied out of the shared build tree into target/<RESULTS> (<TARGET>, or <TARGET>-cli-rs).
rm -rf "$out/surefire-reports.previous" "$BUILD/$BASE/target/surefire-reports"
if [[ -d $out/surefire-reports ]]; then mv "$out/surefire-reports" "$out/surefire-reports.previous"; fi
echo "target $TARGET, client CLI $CLIENT_CLI, tranche ${CLASSES:+(CLASSES) }$TRANCHE: $TESTS" >&2
status=0
# shellcheck disable=SC2086 # MVN_ARGS is a word list
mvn_in "$BASE" test -Pauth-server-quarkus ${home_args[@]+"${home_args[@]}"} "-Dtest=$TESTS" \
    -Dsurefire.failIfNoSpecifiedTests=false $MVN_ARGS > "$out/mvn.log" 2>&1 || status=$?
if [[ -d $BUILD/$BASE/target/surefire-reports ]]; then
    cp -R "$BUILD/$BASE/target/surefire-reports" "$out/surefire-reports"
fi
grep -E '^\[(INFO|WARNING|ERROR)\] Tests run:|BUILD (SUCCESS|FAILURE)' "$out/mvn.log" | tail -40 >&2 || true
# The test run must not have unpacked the zip over the binaries: then it measured the Java CLI.
if [[ $CLIENT_CLI == rs && "$(head -c 4 "$tools/bin/kcadm.sh" | od -An -c | tr -d ' ')" != '177ELF' ]]; then
    echo "CLIENT_CLI=rs: $tools/bin/kcadm.sh is no longer client-cli-rs's binary after the run (Maven re-unpacked" \
        "keycloak-client-cli-dist); the results describe the Java CLI" >&2
    status=4
fi
echo "maven exit $status; log $out/mvn.log, reports $out/surefire-reports" >&2
exit "$status"

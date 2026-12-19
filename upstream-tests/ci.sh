#!/usr/bin/env bash
# Upstream's suites in CI: the `upstream-*` jobs of the GitHub Actions workflow run
# exactly these commands, and `make upstream-ci` runs them locally the same way. A CI job has no Docker socket, so
# nothing here starts a container: the keycloak-rs home is assembled from a release build (rs-home.sh) and Maven runs
# in the job itself (run.sh / distribution/run.sh with RUNNER=local), on the `rs` target only.
#
#   upstream-tests/ci.sh home                  builds keycloak-rs (release) and assembles its home in
#                                              target/upstream-home/rs, packed as target/upstream-home/rs.tar (the
#                                              artifact the suite jobs take: a tar keeps bin/kc.sh's exec bit)
#   upstream-tests/ci.sh run MODULE TRANCHE    runs MODULE's TRANCHE against that home, then prints every test's
#                                              result, the tally and the commonest failures, and gates; when red, it
#                                              also prints the failing classes' reports and the server logs (evidence)
#   upstream-tests/ci.sh evidence MODULE       prints that evidence for the last run's files (a local check)
#
# MODULE: new-framework (tranches in new-framework/tranches/) or distribution (T5; distribution/tranches/). The
# distribution tests need the oracle's admin CLIs in the home (upstream's RawKeycloakDistribution refuses a dist
# without bin/kcadm.sh), which `run distribution` adds from upstream's dist zip: the files the image carries since
# the image build. The new-framework suite does not need them, so the home the push jobs share goes without (the zip is
# 165 MB).
#
# The gate: exit 1 when Maven failed, the run did not finish, any test failed, no test ran (`results.py gate`), or a
# skip-list entry is malformed (`results.py check`). The skip lists are the only allowed exceptions.
# Environment: START_TIMEOUT (seconds per server start, default 300: CI runners are shared), TEST_TIMEOUT (per test
# method, default 10m) and SUITE_TIMEOUT (seconds for the whole run; both under `run`), M2_REPO (Maven
# repository, default target/upstream-m2 so CI can cache it), MVN_ARGS (extra Maven arguments), CLASSES (overrides the
# tranche, as in run.sh).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
HOME_DIR=$REPO/target/upstream-home/rs
VERSION=26.5.3
DIST_ZIP_URL=https://repo1.maven.org/maven2/org/keycloak/keycloak-quarkus-dist/$VERSION/keycloak-quarkus-dist-$VERSION.zip
# sha1 Maven Central publishes for that zip (keycloak-quarkus-dist-26.5.3.zip.sha1).
DIST_ZIP_SHA1=8148769994ffc0ae46ce2e7d0da598fd30344b4c

# What a red run leaves for diagnosis, printed into the job log so a failed job's log carries it without
# downloading an artifact. DIR is
# <module>/target/rs: the surefire report of every class with a failure (stack traces, the test's own output), and each
# server log (one per server start) as the lines that name a problem, then its last lines. Two lines a workflow test
# repeats every second ("Failed to run scheduled task", "Realm default for scheduled workflow ...") are left out of the first. Bounded, so a red run
# adds at most ~1 MB to the log.
EVIDENCE_LINES=${EVIDENCE_LINES:-250} EVIDENCE_TAIL=${EVIDENCE_TAIL:-150} EVIDENCE_REPORTS=${EVIDENCE_REPORTS:-40}
evidence() { # DIR
    local dir=$1 f n=0
    echo "=== failure evidence: surefire reports of classes with a failure ($dir/surefire-reports)"
    while IFS= read -r f; do
        [[ $n -lt $EVIDENCE_REPORTS ]] || { echo "(more failing classes: see the report directory)"; break; }
        n=$((n + 1))
        echo "--- $f"
        head -n 80 "$f" | cut -c1-400
    done < <(grep -lE 'FAILURE!|ERROR!' "$dir"/surefire-reports/*.txt 2> /dev/null || true)
    [[ $n -gt 0 ]] || echo "(no class report with a failure)"
    for f in "$dir"/server-logs/*.log; do
        [[ -f $f ]] || { echo "=== failure evidence: no server log in $dir/server-logs"; break; }
        echo "=== failure evidence: $f ($(wc -l < "$f" | tr -d ' ') lines): lines naming a problem, at most $EVIDENCE_LINES"
        grep -E 'WARN|ERROR|Exception|Timeout|timed out|Failed' "$f" | grep -vE 'Failed to run scheduled task|Realm default for scheduled workflow' | head -n "$EVIDENCE_LINES" | cut -c1-400 || true
        echo "=== failure evidence: $f: last $EVIDENCE_TAIL lines"
        tail -n "$EVIDENCE_TAIL" "$f" | cut -c1-400
    done
}

usage() { sed -n '7,11p' "$0" >&2; exit 2; }

case ${1:-} in
    home)
        [[ $# -eq 1 ]] || usage
        cd "$REPO"
        mkdir -p target/upstream-home
        # One more build when the first one's compiler was SIGKILLed: on a runner shared with other jobs' builds the
        # kernel kills the largest process, and that is keyclaw's release rustc (~2.5-3.6 GiB peak, whatever the
        # source). Only a kill is retried, and only once; a compile error fails at once. The second build starts from
        # the first one's finished crates, so it is keyclaw alone.
        build_log=target/upstream-home/cargo-build.log
        if ! cargo build --locked --release -p keyclaw 2>&1 | tee "$build_log"; then
            grep -q 'SIGKILL' "$build_log" || exit 1
            echo "=== the compiler was SIGKILLed (the runner's memory): building once more"
            cargo build --locked --release -p keyclaw
        fi
        rm -f "$build_log"
        cp "${CARGO_TARGET_DIR:-target}/release/keyclaw" target/upstream-home/keycloak-rs
        # As the Dockerfile does: the artifact carries the stripped binary.
        strip target/upstream-home/keycloak-rs
        bash "$HERE/rs-home.sh" target/upstream-home/keycloak-rs "$HOME_DIR"
        rm target/upstream-home/keycloak-rs
        "$HOME_DIR/bin/kc.sh" --version
        tar -C target/upstream-home -cf target/upstream-home/rs.tar rs
        ;;
    evidence)
        [[ $# -eq 2 ]] || usage
        evidence "$HERE/$2/target/rs"
        ;;
    run)
        [[ $# -eq 3 ]] || usage
        module=$2 tranche=$3
        if [[ ! -d $HOME_DIR && -f $HOME_DIR.tar ]]; then tar -C "$(dirname "$HOME_DIR")" -xf "$HOME_DIR.tar"; fi
        [[ -x $HOME_DIR/bin/kc.sh ]] || { echo "no home in $HOME_DIR: run \`upstream-tests/ci.sh home\` first" >&2; exit 2; }
        export START_TIMEOUT=${START_TIMEOUT:-300}
        # -ntp: no download progress lines (13,000 of them in a cold distribution run).
        # Two bounds, so a hang on keycloak-rs ends as a red, tallied run rather than a job killed at its deadline with
        # no result (T5's BootstrapAdminDistTest#createAdminWithCliOptions waited 20 min, and would have waited for
        # ever, for a `kc.sh start-dev` to exit, inside the harness's beforeEach):
        # - TEST_TIMEOUT (default 10m): JUnit's timeout for every test and lifecycle method, in a separate thread so a
        #   test blocked on a process is abandoned; a timed-out test fails. It does not reach extension callbacks
        #   (where the hang above sits), hence:
        # - SUITE_TIMEOUT (seconds, unset = none): the whole run (Maven, the test JVM, the servers: one process group)
        #   is killed after it. Classes finished by then keep their reports; the job is red ("incomplete" below) whatever
        #   they say. Not surefire's own fork timeout (`surefire.timeout`): with the hang above it never fired.
        export MVN_ARGS="-ntp -Dmaven.repo.local=${M2_REPO:-$REPO/target/upstream-m2} \
            -Djunit.jupiter.execution.timeout.default=${TEST_TIMEOUT:-10m} \
            -Djunit.jupiter.execution.timeout.thread.mode.default=SEPARATE_THREAD ${MVN_ARGS:-}"
        case $module in
            new-framework)
                runner=$HERE/run.sh label=rs ;;
            distribution)
                runner=$HERE/distribution/run.sh label=distribution/rs
                if [[ ! -x $HOME_DIR/bin/kcadm.sh ]]; then
                    zip=$REPO/target/upstream-dist/keycloak-quarkus-dist-$VERSION.zip
                    if [[ ! -f $zip ]] || ! echo "$DIST_ZIP_SHA1  $zip" | sha1sum -c --quiet; then
                        mkdir -p "$(dirname "$zip")"
                        curl -fsSL --retry 3 -o "$zip" "$DIST_ZIP_URL"
                        echo "$DIST_ZIP_SHA1  $zip" | sha1sum -c --quiet
                    fi
                    bash "$HERE/rs-home.sh" --admin-cli "$zip" "$HOME_DIR"
                fi
                ;;
            *) usage ;;
        esac
        started=$(date +%s)
        mkdir -p "$REPO/target"
        log=$REPO/target/upstream-ci-maven.log
        # GNU timeout runs its command in a process group of its own and signals the whole group.
        limit=()
        if [[ -n ${SUITE_TIMEOUT:-} ]]; then limit=(timeout --kill-after=60 "$SUITE_TIMEOUT"); fi
        set +e
        RUNNER=local TARGET_HOME=$HOME_DIR "${limit[@]}" bash "$runner" rs "$tranche" 2>&1 | tee "$log"
        # The runner's code: Maven's, or 1 from its own `results.py gate` when a test failed or none ran.
        mvn_code=${PIPESTATUS[0]}
        set -e
        minutes=$((($(date +%s) - started) / 60))
        # Killed at SUITE_TIMEOUT, or the test JVM crashed: the reports cover only the classes that finished. (Maven
        # alone does not say so: the POMs set maven.test.failure.ignore, so a crashed fork can still end in BUILD
        # SUCCESS.)
        incomplete=$(grep -E 'There was a timeout in the fork|The forked VM terminated|There was an error in the forked process' "$log" | head -3 || true)
        if [[ -n ${SUITE_TIMEOUT:-} && ( $mvn_code -eq 124 || $mvn_code -eq 137 ) ]]; then
            incomplete="killed after SUITE_TIMEOUT=${SUITE_TIMEOUT}s (exit $mvn_code)${incomplete:+; $incomplete}"
        fi
        echo
        echo "=== upstream $module $tranche on rs: every test (class, method, status)"
        python3 "$HERE/results.py" list "$label"
        echo
        echo "=== upstream $module $tranche on rs: commonest failure messages"
        python3 "$HERE/results.py" failures "$label" 30
        echo
        echo "=== upstream $module $tranche on rs: tally (runner exit $mvn_code, $minutes min)"
        python3 "$HERE/results.py" tally "$label"
        echo
        echo "=== gate"
        check_code=0 gate_code=0
        python3 "$HERE/results.py" check || check_code=$?
        python3 "$HERE/results.py" gate "$label" || gate_code=$?
        if [[ $gate_code -ne 0 || $mvn_code -ne 0 ]]; then
            echo
            evidence "$HERE/$module/target/rs"
        fi
        if [[ $mvn_code -ne 0 && $gate_code -eq 0 ]]; then
            echo "Maven exited $mvn_code without a failed test in the reports: a build or harness failure"
        fi
        if [[ -n $incomplete ]]; then
            echo "incomplete: the test JVM did not finish, so classes after the one running then have no result:"
            echo "$incomplete"
        fi
        [[ $check_code -eq 0 && $gate_code -eq 0 && $mvn_code -eq 0 && -z $incomplete ]]
        ;;
    *) usage ;;
esac

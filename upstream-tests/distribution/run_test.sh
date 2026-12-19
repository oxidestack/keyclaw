#!/usr/bin/env bash
# Shell test of run.sh's CLASSES handling and its all-skipped gate. No Maven, no Docker: run.sh runs from
# a temporary copy of the layout with a fake `mvn` (RUNNER=local) or a fake `docker`, which record their arguments and
# write the surefire reports the scenario names.
#
#   upstream-tests/distribution/run_test.sh
set -uo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/run-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

# The layout run.sh expects: <root>/upstream-tests/{results.py,distribution/{run.sh,tranches}} and the upstream sources.
ROOT=$TMP/root
mkdir -p "$ROOT/upstream-tests/distribution" "$ROOT/upstream/keycloak/quarkus/tests/integration/src" "$TMP/bin"
cp "$SRC/run.sh" "$ROOT/upstream-tests/distribution/"
cp -R "$SRC/tranches" "$ROOT/upstream-tests/distribution/"
cp "$SRC/../results.py" "$ROOT/upstream-tests/"
cp -R "$SRC/skips" "$ROOT/upstream-tests/distribution/" 2>/dev/null || true
RUN=$ROOT/upstream-tests/distribution/run.sh
REPORTS=$ROOT/upstream-tests/distribution/target/oracle-distribution/surefire-reports

# Fake mvn: records its arguments, writes one report with the statuses in $FAKE_STATUSES (pass|skip|fail, comma-separated).
cat >"$TMP/bin/mvn" <<'F'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_LOG"
d=target/oracle-distribution/surefire-reports
mkdir -p "$d"
{
    echo '<testsuite>'
    i=0
    for s in ${FAKE_STATUSES//,/ }; do
        i=$((i + 1))
        case $s in
            pass) echo "<testcase classname=\"c.T\" name=\"t$i\"/>" ;;
            skip) echo "<testcase classname=\"c.T\" name=\"t$i\"><skipped message=\"Assumption failed\"/></testcase>" ;;
            fail) echo "<testcase classname=\"c.T\" name=\"t$i\"><failure message=\"boom\"/></testcase>" ;;
        esac
    done
    echo '</testsuite>'
} >"$d/TEST-c.T.xml"
F
# Fake docker: records every call; `run` of the Maven container behaves as mvn above would (reports written by hand).
cat >"$TMP/bin/docker" <<'F'
#!/usr/bin/env bash
echo "docker $*" >>"$FAKE_LOG"
if [[ $1 == run && $* == *--name* ]]; then
    d=$FAKE_REPORTS
    mkdir -p "$d"
    echo '<testsuite><testcase classname="c.T" name="t1"/></testsuite>' >"$d/TEST-c.T.xml"
fi
exit 0
F
chmod +x "$TMP/bin/mvn" "$TMP/bin/docker"

# run <label> [env...] -- args: runs run.sh with the fakes; sets code, and log.
run() {
    rm -rf "$ROOT/upstream-tests/distribution/target"
    : >"$TMP/log"
    env PATH="$TMP/bin:$PATH" FAKE_LOG="$TMP/log" FAKE_REPORTS="$REPORTS" CLEANUP_WAIT=0 "$@" >"$TMP/out" 2>&1
    code=$?
    log=$(cat "$TMP/log")
}

STORAGE=org/keycloak/it/storage/database/dist/MssqlDistTest
# MssqlDistTest is not listed in storage-dist.txt (amd64-only): it goes with the tranche of its package.
grep -q "^ *[^#]*org/keycloak/it/storage/database/dist/" "$SRC/tranches/storage-dist.txt" || { echo "FAIL fixture: storage-dist.txt lists no class of the package"; exit 1; }

# 1. CLASSES of a storage-dist class keeps the tranche's Maven arguments.
run FAKE_STATUSES=pass RUNNER=local CLASSES=$STORAGE "$RUN" oracle-distribution
if [[ $log == *-Ptest-database* ]]; then ok "CLASSES keeps the tranche's mvn-args"; else bad "CLASSES dropped -Ptest-database: $log"; fi
if [[ $log == *"-Dtest=$STORAGE"* ]]; then ok "CLASSES still narrows the selection"; else bad "-Dtest is not the CLASSES value: $log"; fi

# 2. ... and its docker socket (docker runner).
run RUNNER=docker CLASSES=$STORAGE "$RUN" oracle-distribution
if [[ $log == *"/var/run/docker.sock:/var/run/docker.sock"* ]]; then ok "CLASSES keeps the tranche's docker socket"; else bad "no docker socket mounted: $log"; fi

# 3. A class no tranche lists keeps the default behaviour: no tranche arguments, no socket.
run FAKE_STATUSES=pass RUNNER=local CLASSES=org/keycloak/it/Unlisted "$RUN" oracle-distribution
if [[ $log != *-Ptest-database* && $code == 0 ]]; then ok "an unlisted class gets no tranche arguments"; else bad "unlisted class: code $code, $log"; fi

# 4. An explicit TRANCHE decides when given.
run FAKE_STATUSES=pass RUNNER=local CLASSES=org/keycloak/it/Unlisted "$RUN" oracle-distribution storage-dist
if [[ $log == *-Ptest-database* ]]; then ok "an explicit TRANCHE supplies its arguments"; else bad "explicit tranche ignored: $log"; fi

# 4b. A class listed by one tranche (its own line) takes that tranche's arguments.
LISTED=$(grep -v '^\s*#' "$SRC/tranches/storage-dist.txt" | grep -v '^\s*$' | head -1)
run FAKE_STATUSES=pass RUNNER=local CLASSES=$LISTED "$RUN" oracle-distribution
if [[ $log == *-Ptest-database* ]]; then ok "a listed class takes its tranche's arguments"; else bad "listed class: $log"; fi

# 4c. A class two tranches claim (smoke and cli-dist share the cli/dist package): no arguments, a note, as before.
run FAKE_STATUSES=pass RUNNER=local CLASSES=org/keycloak/it/cli/dist/Unlisted "$RUN" oracle-distribution
if [[ $code == 0 ]] && grep -q "matches several tranches" "$TMP/out"; then ok "an ambiguous class is noted, not guessed"; else bad "ambiguous class: code $code"; fi

# 5. Every selected test skipped: non-zero and a line saying so.
run FAKE_STATUSES=skip,skip RUNNER=local CLASSES=$STORAGE "$RUN" oracle-distribution
if ((code != 0)) && grep -q "every test was skipped" "$TMP/out"; then ok "an all-skipped run fails and says so (exit $code)"; else bad "all-skipped run exited $code: $(tail -3 "$TMP/out")"; fi

# 6. Some tests passing among skips stays green; a failure stays red.
run FAKE_STATUSES=pass,skip RUNNER=local CLASSES=$STORAGE "$RUN" oracle-distribution
if ((code == 0)); then ok "pass and skip mixed exits 0"; else bad "mixed run exited $code"; fi
run FAKE_STATUSES=fail,skip RUNNER=local CLASSES=$STORAGE "$RUN" oracle-distribution
if ((code != 0)); then ok "a failure still exits non-zero"; else bad "failing run exited 0"; fi

echo "$fails failed"
exit $((fails > 0))

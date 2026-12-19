#!/usr/bin/env bash
# Tests of ci/lib/test-recap.sh: `bash ci/lib/test-recap_test.sh`, exit 0 when all pass.
set -u
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/test-recap.sh"
fails=0
check() { # NAME EXPECTED ACTUAL
    if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]"; fails=$((fails + 1)); fi
}
has() { # NAME TEXT OUTPUT
    if [[ $3 == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: [$2] not in output"; fails=$((fails + 1)); fi
}
work="$(mktemp -d "${TMPDIR:-/tmp}/test-recap-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
run() { # EXITFILE_CONTENT (empty: no file)
    rm -f "$work/cargo-test.exit"
    if [[ -n ${1-} ]]; then echo "$1" > "$work/cargo-test.exit"; fi
    printf 'test a ... ok\ntest result: ok. 1 passed\n' > "$work/cargo-test.log"
    out="$(KEYCLOAK_RS_DUMP="$work" RECAP_REPEAT_PAUSE=0 RECAP_REPEATS=2 bash "$SCRIPT" 2>&1)"
    code=$?
}
run 0; check "exit 0 passes" 0 "$code"; has "exit 0 named" "the test process exited 0" "$out"
run 101; check "101 fails" 1 "$code"; has "101 named" "exited 101" "$out"; has "repeated" "test recap again (2/2)" "$out"
run 137; check "137 fails" 1 "$code"; has "137 is KILL" "signal KILL (status 137)" "$out"
run 143; has "143 is TERM" "signal TERM (status 143)" "$out"
run 1; has "1 named" "the test process exited 1" "$out"
run ""; check "missing fails" 1 "$code"; has "missing named" "no exit status was written" "$out"
has "log line count" "test log: 2 lines" "$out"
exit "$fails"

#!/usr/bin/env bash
# Tests of ci/lib/bounded.sh's bound: `bash ci/lib/bounded_test.sh`, exit 0 when all pass.
# Each case sources the library in a subshell, so nothing leaks between cases.
set -u
LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/bounded.sh"
fails=0

check() { # NAME EXPECTED ACTUAL
    if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]"; fails=$((fails + 1)); fi
}

# Sourcing prints nothing and sets nothing: the bound is the script's default.
check "sourcing is silent" "" "$(unset CI_RUN_BOUND; source "$LIB" 2>&1)"
check "the default bound" "2700" \
    "$(unset CI_RUN_BOUND; source "$LIB"; ci_bound_start 2700; echo "$CI_BOUND_SECONDS")"

# CI_RUN_BOUND overrides the default, and the reason names it.
out=$(export CI_RUN_BOUND=60; source "$LIB"; ci_bound_start 4200; echo "$CI_BOUND_SECONDS|$CI_BOUND_REASON")
check "CI_RUN_BOUND overrides the default" "60" "${out%%|*}"
check "the reason names the bound" 1 "$(grep -c 'CI_RUN_BOUND=60 s' <<< "$out")"

# The bound expires after its seconds and not before.
check "not expired at once" "no" \
    "$(source "$LIB"; ci_bound_start 100; ci_bound_expired && echo yes || echo no)"
check "expired after the bound" "yes" \
    "$(source "$LIB"; ci_bound_start 1; sleep 2; ci_bound_expired && echo yes || echo no)"

# The give-up names the test that was still running and the last binary started.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
cat > "$log" <<'L'
     Running tests/cluster.rs (target/debug/deps/cluster-abc)
test cluster::fast ... ok
test cluster::slow has been running for over 60 seconds
L
out=$(source "$LIB"; ci_bound_running "$log")
check "names the slow test" 1 "$(grep -c 'running test: cluster::slow' <<< "$out")"
check "does not name a finished test" 0 "$(grep -c 'running test: cluster::fast' <<< "$out")"
check "names the last binary" 1 "$(grep -c 'last started: .*Running tests/cluster.rs' <<< "$out")"

# The kill takes the process and its children.
out=$(source "$LIB"; bash -c 'sleep 300 & wait' & p=$!; sleep 1; ci_bound_kill_tree "$p"; sleep 1; kill -0 "$p" 2> /dev/null && echo alive || echo dead)
check "kill_tree ends the process" dead "$out"

((fails == 0)) && echo "all passed" || { echo "$fails failed"; exit 1; }

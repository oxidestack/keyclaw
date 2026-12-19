#!/usr/bin/env bash
# Tests of ci/lib/submodule-retry.sh: `bash ci/lib/submodule-retry_test.sh`, exit 0 when all pass.
# A stub `git` fails `submodule update` the first FAILS times (leaving a half-filled directory, as a dead clone does)
# and records its calls; no network is touched.
set -u
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/submodule-retry.sh"
fails=0
check() { # NAME EXPECTED ACTUAL
    if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]"; fails=$((fails + 1)); fi
}

work="$(mktemp -d "${TMPDIR:-/tmp}/submodule-retry-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cat > "$work/git" <<'STUB'
#!/usr/bin/env bash
# Stub: `-c http.version=HTTP/1.1 submodule update ... -- <path>` fails while the counter file is below $FAILS.
case " $* " in
*" submodule update "*)
    n=$(($(cat "$STATE/count" 2> /dev/null || echo 0) + 1)); echo "$n" > "$STATE/count"
    echo "$*" >> "$STATE/calls"
    path="${@: -1}"
    if [[ $n -le $FAILS ]]; then mkdir -p "$path"; echo partial > "$path/partial"; exit 128; fi
    mkdir -p "$path"; exit 0 ;;
*" rev-parse --git-path "*) echo "$STATE/gitdir-${@: -1}"; exit 0 ;;
*" rev-parse "*) exit 1 ;; # no HEAD: a half-filled clone
esac
exit 0
STUB
chmod +x "$work/git"

run() { # FAILS ATTEMPTS -> prints "exit|calls|leftover"
    local state="$work/state-$1-$2"; mkdir -p "$state/gitdir-upstream"
    (cd "$work" && rm -rf upstream && STATE="$state" FAILS="$1" GIT="$work/git" SUBMODULE_ATTEMPTS="$2" SUBMODULE_BACKOFF=0 \
        bash "$SCRIPT" upstream/keycloak > "$state/out" 2>&1; code=$?
     echo "$code|$(wc -l < "$state/calls" | tr -d ' ')|$([[ -e upstream/keycloak/partial ]] && echo partial || echo clean)")
}

check "first fetch works: one call, no retry" "0|1|clean" "$(run 0 5)"
check "two failures, then success on the third attempt" "0|3|clean" "$(run 2 5)"
check "always failing: gives up after N attempts with git's exit code" "128|3|partial" "$(run 99 3)"
grep -q 'http.version=HTTP/1.1' "$work/state-0-5/calls" && r=yes || r=no
check "fetches over HTTP/1.1" yes "$r"
grep -q 'fetch attempt 1 of 5 failed' "$work/state-2-5/out" && r=yes || r=no
check "a failed attempt is logged" yes "$r"
grep -q 'fetched on attempt 3 of 5' "$work/state-2-5/out" && r=yes || r=no
check "the retry that worked is named" yes "$r"

[[ $fails -eq 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }

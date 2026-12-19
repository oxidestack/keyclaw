#!/usr/bin/env bash
# Tests of ci/lib/apt-retry.sh: `bash ci/lib/apt-retry_test.sh`, exit 0 when all pass.
# A stub `apt-get` whose `install` fails the first FAILS times with exit 100 (its `update` exits 0 with a warning, as
# a timed-out mirror does) and records its calls; no network is touched.
set -u
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/apt-retry.sh"
fails=0
check() { # NAME EXPECTED ACTUAL
    if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]"; fails=$((fails + 1)); fi
}

work="$(mktemp -d "${TMPDIR:-/tmp}/apt-retry-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cat > "$work/apt-get" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STATE/calls"
case " $* " in
*" update "*) echo "W: Failed to fetch http://deb.debian.org/debian/dists/bookworm/InRelease" >&2; exit 0 ;;
*" install "*)
    n=$(($(cat "$STATE/count" 2> /dev/null || echo 0) + 1)); echo "$n" > "$STATE/count"
    if [[ $n -le $FAILS ]]; then echo "E: Unable to locate package ${@: -1}" >&2; exit 100; fi
    exit 0 ;;
esac
exit 0
STUB
chmod +x "$work/apt-get"

run() { # FAILS ATTEMPTS -> prints "exit|installs|updates"
    local state="$work/state-$1-$2"; mkdir -p "$state"
    STATE="$state" FAILS="$1" APT_GET="$work/apt-get" APT_ATTEMPTS="$2" APT_BACKOFF=0 \
        bash "$SCRIPT" docker.io rsync > "$state/out" 2>&1
    code=$?
    echo "$code|$(grep -c ' install ' "$state/calls")|$(grep -c ' update ' "$state/calls")"
}

check "first install works: one update, one install" "0|1|1" "$(run 0 5)"
check "two failures, then success on the third attempt" "0|3|3" "$(run 2 5)"
check "always failing: gives up after N attempts with apt's exit code" "100|3|3" "$(run 99 3)"
grep -q 'install -y -qq --no-install-recommends docker.io rsync' "$work/state-0-5/calls" && r=yes || r=no
check "installs every package named" yes "$r"
grep -q 'install of docker.io rsync failed on attempt 1 of 5' "$work/state-2-5/out" && r=yes || r=no
check "a failed attempt is logged" yes "$r"
grep -q 'installed on attempt 3 of 5' "$work/state-2-5/out" && r=yes || r=no
check "the retry that worked is named" yes "$r"
bash "$SCRIPT" > /dev/null 2>&1; check "no package: usage error 2" 2 "$?"

[[ $fails -eq 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }

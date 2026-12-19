#!/usr/bin/env bash
# Tests of ci/oracle-shard.sh: `bash ci/oracle-shard_test.sh`, exit 0 when all pass. `cargo` is a stub on
# PATH: `build` gets cargo's JSON for a fake test binary, `run` either the prebuilt one or the stub (the fallback).
set -u
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/oracle-shard.sh"
fails=0
check() { # NAME EXPECTED ACTUAL
    if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]"; fails=$((fails + 1)); fi
}
has() { # NAME TEXT OUTPUT
    if [[ $3 == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: [$2] not in output"; fails=$((fails + 1)); fi
}
work="$(mktemp -d "${TMPDIR:-/tmp}/oracle-shard-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/ws"
# The stub cargo: `--no-run` "builds" keyclaw and the test binary (which exits $FAKE_TEST_EXIT) and prints the JSON line
# cargo prints for it; a run without --no-run is the fallback's test run.
cat > "$work/bin/cargo" << 'EOF'
#!/usr/bin/env bash
echo "cargo $*" >> "$WORK/cargo.calls"
if [[ " $* " == *" --no-run "* ]]; then
    mkdir -p target/debug/deps
    printf '#!/usr/bin/env bash\necho "prebuilt oracle shard=$KEYCLOAK_RS_SHARD"\nexit ${FAKE_TEST_EXIT:-0}\n' > target/debug/deps/oracle-0123456789abcdef
    printf '#!/bin/sh\n' > target/debug/keyclaw
    chmod +x target/debug/deps/oracle-0123456789abcdef target/debug/keyclaw
    if [[ " $* " == *" --message-format=json-render-diagnostics "* ]]; then
        echo '{"reason":"compiler-artifact","package_id":"path+file:///w#keyclaw@26.5.3","target":{"kind":["lib"],"name":"keyclaw","test":true},"executable":null,"fresh":false}'
        echo "{\"reason\":\"compiler-artifact\",\"package_id\":\"path+file:///w#keyclaw@26.5.3\",\"target\":{\"kind\":[\"test\"],\"crate_types\":[\"bin\"],\"name\":\"oracle\",\"test\":true},\"executable\":\"$PWD/target/debug/deps/oracle-0123456789abcdef\",\"fresh\":false}"
        echo '{"reason":"build-finished","success":true}'
    fi
else
    echo "fallback cargo test shard=$KEYCLOAK_RS_SHARD"
    exit "${FAKE_TEST_EXIT:-0}"
fi
EOF
chmod +x "$work/bin/cargo"
export PATH="$work/bin:$PATH" WORK="$work" KEYCLOAK_RS_SHARD=2/3
ws="$work/ws"
script() { (cd "$ws" && KEYCLOAK_RS_DUMP="$ws/dump" bash "$SCRIPT" "$@" 2>&1); }

out="$(script build)"; code=$?
check "build exits 0" 0 "$code"; has "build reports the archive" "into target/oracle-shard/oracle.tar.gz" "$out"
check "build records the binary" "target/debug/deps/oracle-0123456789abcdef" "$(cat "$ws/target/oracle-shard/oracle.path" 2> /dev/null)"
cp "$ws/target/oracle-shard/oracle.tar.gz" "$work/good.tar.gz"

# A shard: a fresh checkout with only the artifact restored.
fresh() { rm -rf "$ws" "$work/cargo.calls"; mkdir -p "$ws/target/oracle-shard"; }

fresh; cp "$work/good.tar.gz" "$ws/target/oracle-shard/oracle.tar.gz"
out="$(script run)"; code=$?
check "run exits 0" 0 "$code"; has "run uses the prebuilt binary" "prebuilt oracle shard=2/3" "$out"
check "run writes the test's status" 0 "$(cat "$ws/dump/cargo-test.exit")"
has "run logs the test" "prebuilt oracle shard=2/3" "$(cat "$ws/dump/cargo-test.log")"
check "run does not build" "" "$(cat "$work/cargo.calls" 2> /dev/null)"

fresh; cp "$work/good.tar.gz" "$ws/target/oracle-shard/oracle.tar.gz"
out="$(FAKE_TEST_EXIT=101 script run)"; code=$?
check "a failing test leaves the step green" 0 "$code"; check "and its status in cargo-test.exit" 101 "$(cat "$ws/dump/cargo-test.exit")"

fresh
out="$(script run)"; code=$?
has "no archive is named" "was not restored; building it in this job" "$out"; has "no archive falls back" "fallback cargo test shard=2/3" "$out"
check "fallback status" 0 "$(cat "$ws/dump/cargo-test.exit")"
has "fallback builds first" "cargo test --locked --no-run --test oracle" "$(cat "$work/cargo.calls")"

fresh; head -c "$(($(wc -c < "$work/good.tar.gz") / 2))" "$work/good.tar.gz" > "$ws/target/oracle-shard/oracle.tar.gz"
out="$(script run)"; code=$?
has "a truncated archive falls back" "does not unpack" "$out"; has "and builds" "fallback cargo test" "$out"

fresh; (cd "$ws" && tar -czf target/oracle-shard/oracle.tar.gz --files-from /dev/null)
out="$(script run)"; code=$?
has "an empty archive falls back" "names no executable test binary" "$out"

out="$(script bogus)"; code=$?
check "unknown mode" 2 "$code"
exit "$fails"

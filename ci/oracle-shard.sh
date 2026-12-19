#!/usr/bin/env bash
# The oracle scenario shards' one shared build.
#
#   bash ci/oracle-shard.sh build   job test-oracle-build: `cargo test --no-run --test oracle` once, then packs the test
#                                   binary and target/debug/keyclaw (the binary it starts, by its build-time path
#                                   CARGO_BIN_EXE_keyclaw) into $ORACLE_SHARD_ARCHIVE, the job's artifact
#   bash ci/oracle-shard.sh run     jobs test-oracle-<i>of3: unpacks that archive and runs the test binary for the
#                                   shard KEYCLOAK_RS_SHARD names, writing $KEYCLOAK_RS_DUMP/cargo-test.{exit,log} for
#                                   ci/lib/test-recap.sh
#
# Why: each shard used to compile the same test binary cold, because a job's cache holds only the registry (target/ is
# too large to cache). Under load one such build took 22 to 39 min, and with a ~41-57 min replay the job hit its 90 min
# deadline. Built once, the three replays start at once.
#
# An archive that did not arrive or does not unpack (gzip's CRC catches a truncated download) is not an error: `run`
# then says so and builds here, as every shard did before, so a lost artifact costs time, never a result. The shards
# run even when test-oracle-build failed (`!cancelled()`), since a failed artifact upload fails that job
# after a good build. Both
# binaries are run from the same workspace path they were built at (every job's container has the checkout at
# /__w/<repo>/<repo>), so CARGO_MANIFEST_DIR and CARGO_BIN_EXE_keyclaw, fixed at compile time, hold.
set -euo pipefail

archive="${ORACLE_SHARD_ARCHIVE:-target/oracle-shard/oracle.tar.gz}"
pathfile=target/oracle-shard/oracle.path

build() {
    mkdir -p "$(dirname "$archive")" "$(dirname "$pathfile")"
    local json=target/oracle-shard/build.json
    # JSON on stdout names the test executable exactly; the build's own progress and diagnostics stay on stderr.
    cargo test --locked --no-run --test oracle --message-format=json-render-diagnostics > "$json"
    local exe
    exe="$(grep '"reason":"compiler-artifact"' "$json" | grep '"name":"oracle"' | grep -F '"kind":["test"]' \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1)"
    [[ -n $exe && -x $exe ]] || { echo "oracle-shard: no oracle test executable in cargo's output ($json)" >&2; exit 1; }
    # Relative to the workspace, which every job has at the same path: the archive then unpacks in place.
    exe="${exe#"$PWD/"}"; exe="${exe#"$(pwd -P)/"}"
    [[ -x target/debug/keyclaw ]] || { echo "oracle-shard: target/debug/keyclaw was not built" >&2; exit 1; }
    echo "$exe" > "$pathfile"
    local start=$SECONDS
    tar -cf - "$pathfile" "$exe" target/debug/keyclaw | gzip -1 > "$archive"
    echo "oracle-shard: packed $exe ($(du -h "$exe" | cut -f1)) and target/debug/keyclaw ($(du -h target/debug/keyclaw | cut -f1)) into $archive: $(wc -c < "$archive") bytes in $((SECONDS - start)) s"
}

run() {
    local shard="${KEYCLOAK_RS_SHARD:?KEYCLOAK_RS_SHARD is not set}"
    local dump="${KEYCLOAK_RS_DUMP:?KEYCLOAK_RS_DUMP is not set}"
    mkdir -p "$dump"
    local cmd=() why="" exe=""
    if [[ ! -f $archive ]]; then
        why="$archive was not restored"
    elif ! tar -xzf "$archive"; then
        why="$archive does not unpack ($(wc -c < "$archive") bytes)"
    elif ! exe="$(cat "$pathfile" 2> /dev/null)" || [[ -z $exe || ! -x $exe ]]; then
        why="the archive names no executable test binary ('$exe')"
    elif [[ ! -x target/debug/keyclaw ]]; then
        why="the archive holds no target/debug/keyclaw"
    fi
    if [[ -z $why ]]; then
        echo "oracle-shard: running the test binary test-oracle-build made: $exe"
        cmd=("$exe")
    else
        echo "== oracle-shard: no prebuilt test binary: $why; building it in this job (cold) =="
        cargo test --locked --no-run --test oracle
        cmd=(cargo test --locked --no-fail-fast --test oracle)
    fi
    echo "cargo test --test oracle (shard $shard)"
    # The whole run goes to a file as well, and its recap is printed by the next step (see `test`).
    set +e
    ( "${cmd[@]}" && echo 0 > "$dump/cargo-test.exit" || echo $? > "$dump/cargo-test.exit" ) 2>&1 | tee "$dump/cargo-test.log" \
        || echo "== the log pipe (tee) ended with status $?; the test's own status is in cargo-test.exit =="
    return 0
}

case "${1-}" in
    build) build ;;
    run) run ;;
    *) echo "usage: bash ci/oracle-shard.sh build|run" >&2; exit 2 ;;
esac

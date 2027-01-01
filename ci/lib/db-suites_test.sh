#!/usr/bin/env bash
# The tests of ci/lib/db-suites.sh's verdicts, with a stub `cargo` and stub counters: bash ci/lib/db-suites_test.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=ci/lib/db-suites.sh
source ./db-suites.sh

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0
check() { # NAME WANTED COMMAND...
    local name=$1 want=$2 got=0
    shift 2
    "$@" || got=1
    [[ $got == "$want" ]] || { echo "FAIL $name: $got, wanted $want"; failed=1; }
}

check "only the probe's own connection" 1 db_reached 10 11 1
check "the suite connected" 0 db_reached 10 12 1
check "no connection, a free probe" 1 db_reached 10 10 0
check "one connection, a free probe" 0 db_reached 10 11 0
check "the server restarted under the suite" 0 db_reached 400 28 1
check "the counter could not be read before" 1 db_reached "" 5 0
check "the counter could not be read after" 1 db_reached 5 "" 0

mkdir "$work/bin"
printf '#!/bin/sh\nexit "${STUB_EXIT:-0}"\n' > "$work/bin/cargo"
printf '#!/bin/sh\nshift 3\nexec "$@"\n' > "$work/bin/timeout"
chmod 755 "$work/bin/cargo" "$work/bin/timeout"
PATH=$work/bin:$PATH
DB_SUITE_LOGS=$work/logs db_init stub
counter_still() { echo 7; }
counter_moving() { echo x >> "$work/ticks"; wc -l < "$work/ticks" | tr -d ' '; }

db_suite skipped counter_still 0 > /dev/null
db_suite green counter_moving 0 > /dev/null
STUB_EXIT=101 db_suite red counter_moving 0 > /dev/null
check "the skipped suite fails" 0 grep -q '^skipped: FAILED (never reached the database)' "$DB_LOGS/SUMMARY"
check "the suite that connected passes" 0 grep -q '^green: ok,' "$DB_LOGS/SUMMARY"
check "cargo's failure is kept" 0 grep -q '^red: FAILED (cargo exit 101)' "$DB_LOGS/SUMMARY"
check "two suites failed" 0 test "$DB_FAILED" = 2
check "the report fails" 1 bash -c 'source ./db-suites.sh; DB_NAME=x DB_FAILED=1 DB_LOGS='"$work/logs"'; db_report > /dev/null 2>&1'

((failed == 0)) && echo "db-suites: all tests passed"
exit "$failed"

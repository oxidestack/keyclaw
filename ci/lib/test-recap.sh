#!/usr/bin/env bash
# The end-of-run recap of a `cargo test` job whose run wrote $KEYCLOAK_RS_DUMP/cargo-test.{exit,log}.
# Exit 0 when the test process exited 0, 1 otherwise (also when it left no exit status).
#
# The first line names how the test process ended: its exit status, and the signal when the status is 128+N
# (a SIGKILL or OOM kill is 137). Pipeline 01a21385 (2026-11-25), test-oracle-2of3: the job ended "Job failed (exit 1)"
# with nothing printed after "running for over 60 seconds". The runner's own log shows why the log was bare: its
# upload_log request failed 13 s before the job ended ("ошибка отправки журнала"), the chunk holding the test result and
# the recap was dropped, and the runner does not resend it (the same warning is in 90 runner lines of a week, most of
# them on jobs that then succeeded). So a failing recap is printed again after a pause, and each print is short enough
# to read on its own: a later upload carries the status even if the first one was lost.
set -u
dump="${KEYCLOAK_RS_DUMP:?KEYCLOAK_RS_DUMP is not set}"
exitfile="$dump/cargo-test.exit"
log="$dump/cargo-test.log"
pause="${RECAP_REPEAT_PAUSE:-20}"
repeats="${RECAP_REPEATS:-2}"

status="$(cat "$exitfile" 2> /dev/null || true)"
if [[ ! $status =~ ^[0-9]+$ ]]; then
    what="no exit status was written: the test step ended before the test process did (step killed, or its shell failed)"
    status="none"
elif ((status == 0)); then
    what="the test process exited 0"
elif ((status > 128 && status < 192)); then
    what="the test process was killed by signal $(kill -l "$((status - 128))" 2> /dev/null || echo "$((status - 128))") (status $status)"
elif ((status == 101)); then
    what="the test process exited 101: a test failed, or cargo reported an error"
else
    what="the test process exited $status"
fi

recap() {
    echo "== test recap (exit $status: $what) =="
    if [[ -f $log ]]; then
        echo "test log: $(($(wc -l < "$log"))) lines, last: $(tail -n 1 "$log" | cut -c1-200)"
    else
        echo "test log: $log does not exist"
    fi
    cat "$dump/not-run.txt" 2> /dev/null || true
    grep -E '^(test result|error: )|^failures:|panicked at|difference\(s\)' "$log" 2> /dev/null || true
    grep -h -A40 'panicked at' "$log" 2> /dev/null | cut -c1-300 || true
    grep -h '^FAILED SCENARIO ' "$log" 2> /dev/null | cut -c1-320 || true
}

recap
if [[ $status == 0 ]]; then exit 0; fi
for ((i = 1; i <= repeats; i++)); do
    sleep "$pause"
    echo "== test recap again ($i/$repeats): exit $status: $what; the log upload may have dropped the first print =="
    grep -E '^(test result|error: )|^failures:|panicked at|difference\(s\)|^FAILED SCENARIO ' "$log" 2> /dev/null | cut -c1-320 | tail -n 30 || true
done
exit 1

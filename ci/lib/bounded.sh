# shellcheck shell=bash
# Sourced by the Docker-bound CI scripts: ci/postgres-swap.sh, postgres-docker.sh, postgres-upgrade.sh, cluster.sh, mysql-schema.sh,
# scenario-docker.sh, old-suite-cli.sh and consumer-tests/testcontainers-keycloak/ci.sh.
#
# A GitHub Actions job ends at its `timeout-minutes` and the runner then discards the VM, but a job cancelled that way
# prints nothing about what it was doing and runs none of its cleanup. A script therefore bounds its own inner run:
# CI_RUN_BOUND seconds (each script sets its default, 15 to 20 min under its job's timeout, to leave the setup before
# the run and the cleanup after it inside the timeout). Past that the script prints what was running, kills its own
# process tree, runs its cleanup and exits 124, so the log names the hung test and the failure artifacts are still
# uploaded.
#
# Use, in the loop that already watches the run:
#   ci_bound_start 2700                       # once, before the run starts (CI_RUN_BOUND overrides the default)
#   ... while kill -0 "$run"; do
#           if ci_bound_expired; then ci_bound_giveup "$run" "$log"; sweep; exit 124; fi
#       ...
# $log is the file the run's output is copied to (cargo test or Maven output).

ci_bound_start() { # DEFAULT_SECONDS
    CI_BOUND_SECONDS=${CI_RUN_BOUND:-$1}
    CI_BOUND_REASON="CI_RUN_BOUND=${CI_BOUND_SECONDS} s (the job's timeout is later)"
    CI_BOUND_DEADLINE=$((SECONDS + CI_BOUND_SECONDS))
}

ci_bound_expired() {
    [[ $SECONDS -ge $CI_BOUND_DEADLINE ]]
}

# The tests still running: the ones cargo reported "has been running for over 60 seconds" and never finished, and the
# last test binary, Maven class and run.sh step it started (Maven and the run.sh wrapper print theirs on stdout).
ci_bound_running() { # LOG
    local log=$1
    [[ -s $log ]] || { echo "  (no output captured)"; return; }
    awk '
        /^test .* has been running for over [0-9]+ seconds/ { name = $2; slow[name] = 1; next }
        /^test .* \.\.\. (ok|FAILED|ignored)/ { delete slow[$2] }
        END { for (n in slow) print "  running test: " n }
    ' "$log" | sort
    local last
    last=$(grep -E '^ *Running |^\[INFO\] Running |^=== run\.sh ' "$log" | tail -1 || true)
    [[ -z $last ]] || echo "  last started: $last"
    echo "  last output lines:"
    tail -5 "$log" | cut -c1-200 | sed 's/^/    /'
}

# Every descendant of PID, deepest first, then PID itself: TERM, a pause, KILL for what is left. Never a pattern kill.
ci_bound_kill_tree() { # PID
    local pids=() queue=("$1") p
    if command -v pgrep > /dev/null; then
        while ((${#queue[@]})); do
            p=${queue[0]}
            queue=("${queue[@]:1}")
            pids=("$p" ${pids[@]+"${pids[@]}"})
            # shellcheck disable=SC2207
            queue+=($(pgrep -P "$p" || true))
        done
    else
        pids=("$1")
    fi
    kill -s TERM "${pids[@]}" 2> /dev/null || true
    sleep 5
    kill -s KILL "${pids[@]}" 2> /dev/null || true
}

ci_bound_giveup() { # PID LOG
    echo "== gave up: the run did not end within ${CI_BOUND_REASON:-CI_RUN_BOUND=${CI_BOUND_SECONDS} s} ==" >&2
    ci_bound_running "$2" >&2
    ci_bound_kill_tree "$1"
}

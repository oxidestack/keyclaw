#!/usr/bin/env bash
# A third-party client's own test suite against one Keycloak image: the oracle or keycloak-rs.
#
#   [ORACLE_IMAGE=<image>] [IMAGE=<image>] consumer-tests/run.sh SUITE TARGET [TRANCHE]
#     e.g. consumer-tests/run.sh testcontainers-keycloak oracle smoke
#
# SUITE is a directory under consumer-tests/ holding the suite's own runner, `run.sh <label> <image>`, which runs the
# suite unmodified, honours TESTS=<surefire -Dtest pattern> and leaves JUnit reports in
# consumer-tests/<SUITE>/target/<label>/surefire-reports. TARGET is oracle ($ORACLE_IMAGE, default
# quay.io/keycloak/keycloak:26.5.3) or rs ($IMAGE, default keycloak-rs:26.5.3; built by `make image`).
# TRANCHE is all (default: the whole suite minus the suite's skips.txt) or a file consumer-tests/<SUITE>/tranches/
# <TRANCHE>.txt, one `Class[#method]` per line (# comments), which becomes TESTS. A tranche's results are labelled
# <TARGET>-<TRANCHE> so they never overwrite a whole-suite run (labelled <TARGET>).
# Per-test results: consumer-tests/results.py tally|diff|list|failures|gate SUITE/<label>.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
usage="usage: run.sh SUITE oracle|rs [all|TRANCHE]"
suite=${1:?$usage}
target=${2:?$usage}
tranche=${3:-all}
dir=$HERE/$suite

[[ -x $dir/run.sh ]] || { echo "no suite runner $dir/run.sh" >&2; exit 2; }
case $target in
    oracle) image=${ORACLE_IMAGE:-quay.io/keycloak/keycloak:26.5.3} ;;
    rs) image=${IMAGE:-keycloak-rs:26.5.3} ;;
    *) echo "$usage" >&2; exit 2 ;;
esac

if [[ $tranche = all ]]; then
    label=$target
    unset TESTS
else
    file=$dir/tranches/$tranche.txt
    [[ -f $file ]] || { echo "no tranche $file" >&2; exit 2; }
    # Comments start with `# `; a `Class#method` entry keeps its `#`.
    entries=$(grep -v '^[[:space:]]*#' "$file" | sed -e 's/[[:space:]]*$//' -e '/^$/d')
    [[ -n $entries ]] || { echo "tranche $file names no test" >&2; exit 2; }
    # A tranche never names a test the suite's skip list excludes: both targets would skip it differently.
    if [[ -f $dir/skips.txt ]]; then
        skipped=$({ grep -v '^#' "$dir/skips.txt" || true; } | sed -e '/^ *$/d' -e 's/ · .*//')
        while IFS= read -r entry; do
            while IFS= read -r skip; do
                if [[ $entry = "$skip" || $entry = "$skip#"* ]]; then
                    echo "tranche $file names $entry, which skips.txt excludes ($skip)" >&2
                    exit 2
                fi
            done <<< "$skipped"
        done <<< "$entries"
    fi
    label=$target-$tranche
    TESTS=$(paste -sd, - <<< "$entries")
    export TESTS
fi

echo "suite $suite, target $target ($image), tranche $tranche, label $label" >&2
set +e
"$dir/run.sh" "$label" "$image"
code=$?
set -e

# A loaded host can miss a suite's own startup timeout (testcontainers-keycloak: 2 minutes, fixed in its code, and the
# oracle's JVM needs most of it). Tests that failed with "Container startup failed" are rerun, up to
# STARTUP_RERUNS times (default 2), into <label>-rerun; results.py lays <label>-rerun over <label> for those tests
# only. Any other failure is a result and is never rerun. STARTUP_RERUNS=0 switches this off.
rm -rf "$dir/target/$label-rerun" "$dir/target/$label-rerun.tmp"
for ((attempt = 1; attempt <= ${STARTUP_RERUNS:-2}; attempt++)); do
    timeouts=$("$HERE/results.py" startup-timeouts "$suite/$label")
    [[ -n $timeouts ]] || break
    echo "rerun $attempt of startup timeouts: $timeouts" >&2
    set +e
    TESTS=$timeouts "$dir/run.sh" "$label-rerun.tmp" "$image"
    set -e
    "$HERE/results.py" merge-rerun "$suite/$label" "$suite/$label-rerun.tmp"
    rm -rf "$dir/target/$label-rerun.tmp"
done
"$HERE/results.py" tally "$suite/$label"
exit $code

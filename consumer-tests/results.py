#!/usr/bin/env python3
"""Per-test results of consumer-tests/run.sh, through upstream-tests/results.py.

  results.py list SUITE/LABEL                    one line per test: class, method, status
  results.py tally SUITE/LABEL...                counts per label
  results.py diff SUITE/LABEL_A SUITE/LABEL_B    tests whose status differs; exit 1 when any does
  results.py failures SUITE/LABEL [N]            the N most common first lines of failure messages
  results.py gate SUITE/LABEL [EXPECTED]         exit 1 when a test failed or none ran; with EXPECTED (a file of
                                                 known failures, e.g. testcontainers-keycloak/expected-failures.txt),
                                                 exit 1 when a test outside it failed, or an entry no longer fails
  results.py startup-timeouts SUITE/LABEL        surefire -Dtest pattern of the tests that failed only because the
                                                 container did not start in the suite's own timeout (run.sh reruns them)
  results.py merge-rerun SUITE/LABEL SUITE/TMP   files TMP's reports as the next rerun round of LABEL

LABEL is what consumer-tests/run.sh wrote: <TARGET> for a whole-suite run, <TARGET>-<TRANCHE> for a tranche (e.g.
testcontainers-keycloak/oracle-smoke). Reports are read from consumer-tests/<SUITE>/target/<LABEL>/surefire-reports;
statuses are upstream-tests/results.py's (a suite's skips.txt entries never run, so they are absent, not skipped;
skip:upstream is a test the suite itself disabled or aborted). When <LABEL>-rerun exists (startup-timeout reruns, see
run.sh), a test that failed in LABEL takes its last rerun's status; nothing else is overlaid.
"""
import contextlib
import glob
import importlib.util
import io
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
UPSTREAM = os.path.join(os.path.dirname(HERE), "upstream-tests", "results.py")
STARTUP_FAILED = "Container startup failed"


def load_upstream():
    spec = importlib.util.spec_from_file_location("upstream_results", UPSTREAM)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


UP = load_upstream()
UPSTREAM_RESULTS = UP.results


def split(arg):
    suite, _, label = arg.rpartition("/")
    if not suite or not label:
        sys.exit(f"{arg}: expected SUITE/LABEL")
    if not os.path.isdir(os.path.join(HERE, suite)):
        sys.exit(f"{arg}: no suite consumer-tests/{suite}")
    return suite, label


def reports(arg):
    suite, label = split(arg)
    return os.path.join(HERE, suite, "target", label, "surefire-reports")


def raw(arg):
    """One label's reports, read by upstream-tests/results.py (MODULE relative to upstream-tests/)."""
    suite, label = split(arg)
    return UPSTREAM_RESULTS(os.path.relpath(os.path.join(HERE, suite), os.path.dirname(UPSTREAM)) + "/" + label)


def results(arg):
    rows = raw(arg)
    rerun = raw(arg + "-rerun")
    for key, value in rerun.items():
        if rows.get(key, ("",))[0] == "fail":
            rows[key] = value
    return rows


def startup_timeouts(arg):
    tests = []
    for (cls, method), (status, message) in sorted(results(arg).items()):
        if status == "fail" and message.startswith(STARTUP_FAILED):
            # Surefire selects a parameterised test by its method name, every invocation at once.
            test = cls.rsplit(".", 1)[-1] + "#" + method.split("(", 1)[0].split("[", 1)[0]
            if test not in tests:
                tests.append(test)
    return ",".join(tests)


def merge_rerun(arg, tmp):
    """Copies TMP's reports into LABEL-rerun as round N; later rounds sort after earlier ones and win."""
    target = reports(arg + "-rerun")
    os.makedirs(target, exist_ok=True)
    rounds = {name.rsplit(".r", 1)[-1].split(".", 1)[0] for name in os.listdir(target) if ".r" in name}
    n = len(rounds) + 1
    for path in sorted(glob.glob(os.path.join(reports(tmp), "TEST-*.xml"))):
        name = os.path.basename(path)[: -len(".xml")]
        shutil.copy(path, os.path.join(target, f"{name}.r{n:02}.xml"))


def entries(path):
    """EXPECTED's lines: `<Class>[#<method>] · <reason>`, `#` comments; each entry has a written reason."""
    out, problems = [], []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            test, _, reason = line.partition(" · ")
            if not reason.strip():
                problems.append(f"{path}:{n}: no reason (`<Class>[#<method>] · <reason>`)")
            out.append(test)
    return out, problems


def matches(entry, key):
    """A `Class` entry matches each of its tests; `Class#method` each invocation of that method."""
    cls, _, method = entry.partition("#")
    test_cls, test_method = key
    if test_cls.rsplit(".", 1)[-1] != cls:
        return False
    return not method or re.split(r"[(\[]", test_method, maxsplit=1)[0] == method


def gate_expected(arg, path):
    rows = results(arg)
    expected, problems = entries(path)
    for problem in problems:
        print(problem)
    failed = sorted(key for key, (status, _) in rows.items() if status == "fail")
    unexpected = [key for key in failed if not any(matches(e, key) for e in expected)]
    # An entry whose tests did not run here (a tranche without them) is neither stale nor met.
    stale = [e for e in expected
             if any(matches(e, key) for key in rows) and not any(matches(e, key) for key in failed)]
    for cls, method in failed:
        message = rows[(cls, method)][1]
        tag = "FAIL" if (cls, method) in unexpected else "expected FAIL"
        print(f"{tag} {cls}#{method}: {message.splitlines()[0] if message else ''}"[:300])
    for entry in stale:
        print(f"STALE {entry}: listed in {path} but no longer fails; delete the entry")
    if not rows:
        print(f"{arg}: no test reports, nothing ran")
        return 1
    print(f"{arg}: {len(rows)} tests, {len(failed)} failed, {len(unexpected)} unexpected, {len(stale)} stale")
    return 1 if unexpected or stale or problems else 0


def main(argv):
    if len(argv) == 3 and argv[0] == "gate":
        split(argv[1])
        return gate_expected(argv[1], argv[2])
    if len(argv) == 2 and argv[0] == "startup-timeouts":
        print(startup_timeouts(argv[1]))
        return 0
    if len(argv) == 3 and argv[0] == "merge-rerun":
        merge_rerun(argv[1], argv[2])
        return 0
    if len(argv) < 2 or argv[0] not in ("list", "tally", "diff", "failures", "gate"):
        print(__doc__, file=sys.stderr)
        return 2
    for arg in argv[1:3] if argv[0] == "diff" else argv[1:2] if argv[0] != "tally" else argv[1:]:
        split(arg)
    # upstream-tests/results.py's commands, reading SUITE/LABEL through results() above.
    UP.results = results
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = UP.main(argv)
    text = out.getvalue()
    sys.stdout.write(text)
    if argv[0] == "diff":
        differ = sum(1 for line in text.splitlines() if line)
        print(f"{differ} differ")
        return 1 if differ else 0
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

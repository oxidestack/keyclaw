#!/usr/bin/env python3
"""The CI gate of the old suite's cli tranche, over upstream-tests/results.py's per-test results.

  cli-gate.py TARGET [EXPECTED]

TARGET is a label run.sh wrote under upstream-tests/old-suite/target: oracle-distribution, oracle-distribution-cli-rs or
rs-cli-rs. Exit 1 when the run holds other than EXPECTED_TESTS tests (default 71, the tranche's size), when a test failed
or was skipped and is not an entry of EXPECTED (a file of `<class>#<method> · <ticket>: <reason>` lines, see
cli-expected-failures.txt; every entry must name a ticket), or when an entry of EXPECTED passed. Every non-passing test is
printed with its ticket or as unexpected.
"""
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("upstream_results", os.path.join(os.path.dirname(HERE), "results.py"))
UP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(UP)


def expected(path):
    entries = {}
    if not path:
        return entries
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            test, _, reason = (p.strip() for p in line.partition("·"))
            if not re.match(r"[\w.$]+#[\w$]+$", test) or not re.match(r"\d{4}\b", reason):
                sys.exit(f"{path}:{n}: expected `<class>#<method> · <nnnn>: <reason>`")
            entries[test] = reason
    return entries


def main(argv):
    if len(argv) not in (1, 2):
        print(__doc__)
        return 2
    label = argv[0]
    known = expected(argv[1] if len(argv) == 2 else None)
    rows = UP.results("old-suite/" + label)
    want = int(os.environ.get("EXPECTED_TESTS", "71"))
    bad = 0
    seen = set()
    for (cls, method), (status, message) in sorted(rows.items()):
        key = f"{cls}#{method}"
        if status == "pass":
            continue
        first = message.splitlines()[0][:200] if message else ""
        if key in known:
            seen.add(key)
            print(f"KNOWN {status} {key}: {known[key]} ({first})")
        else:
            bad += 1
            print(f"UNEXPECTED {status} {key}: {first}")
    for key in sorted(set(known) - seen):
        bad += 1
        print(f"STALE {key}: listed as failing and it does not fail any more (delete the entry)")
    if len(rows) != want:
        bad += 1
        print(f"{label}: {len(rows)} tests ran, the tranche has {want}")
    print(f"{label}: {len(rows)} tests, {len(known)} known, {bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

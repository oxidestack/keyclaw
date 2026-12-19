#!/usr/bin/env python3
"""Per-test results of consumer-tests/testcontainers-keycloak/run.sh.

  results.py list LABEL            one line per test: class, method, status
  results.py tally LABEL...        tests, pass, fail, skipped (by the suite itself) per label
  results.py diff LABEL_A LABEL_B  tests whose status differs between two labels, with B's failure message;
                                   exit 1 when any differs

Reports are read from target/<LABEL>/surefire-reports/TEST-*.xml. skips.txt entries never run, so they are absent.
"""
import glob
import os
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))


def results(label):
    rows = {}
    for path in sorted(glob.glob(os.path.join(HERE, "target", label, "surefire-reports", "TEST-*.xml"))):
        for case in ET.parse(path).getroot().iter("testcase"):
            status, message = "pass", ""
            problem = case.find("failure") if case.find("failure") is not None else case.find("error")
            if case.find("skipped") is not None:
                status = "skip"
            elif problem is not None:
                status = "fail"
                message = (problem.get("message") or problem.get("type") or "").strip().splitlines()
                message = message[0][:200] if message else ""
            rows[(case.get("classname").rsplit(".", 1)[-1], case.get("name"))] = (status, message)
    return rows


def main(argv):
    if len(argv) >= 2 and argv[0] == "list":
        for (cls, name), (status, message) in sorted(results(argv[1]).items()):
            print(f"{cls}\t{name}\t{status}\t{message}")
        return 0
    if len(argv) >= 2 and argv[0] == "tally":
        for label in argv[1:]:
            rows = results(label).values()
            count = lambda s: sum(1 for status, _ in rows if status == s)
            print(f"{label}: tests {len(rows)}, pass {count('pass')}, fail {count('fail')}, skip {count('skip')}")
        return 0
    if len(argv) == 3 and argv[0] == "diff":
        a, b = results(argv[1]), results(argv[2])
        differ = 0
        for key in sorted(set(a) | set(b)):
            sa, sb = a.get(key, ("absent", ""))[0], b.get(key, ("absent", ""))
            if sa != sb[0]:
                differ += 1
                print(f"{key[0]}#{key[1]}\t{argv[1]}={sa}\t{argv[2]}={sb[0]}\t{sb[1]}")
        print(f"{differ} differ")
        return 1 if differ else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

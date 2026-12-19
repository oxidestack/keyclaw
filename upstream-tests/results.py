#!/usr/bin/env python3
"""Per-test results of upstream-tests/run.sh, for comparing targets.

  results.py list TARGET                one line per test: class, method, status
  results.py diff TARGET_A TARGET_B     tests whose status differs between two targets
  results.py tally TARGET...            counts per target: tests, pass, fail, skips per category
  results.py packages TARGET            the same counts per upstream package
  results.py failures TARGET [N]        the N most common first lines of failure messages (default 15)
  results.py check                      validates the skip lists (see SkipList.java): categories, a written reason on every
                                        entry, Rust ports named by not-applicable entries
  results.py gate TARGET [--fail-all-skipped]  the CI gate: exit 1 when a test failed or none ran; every failed
                                        test is printed. Skips pass: the skip lists are the only exceptions; with --fail-all-skipped a
                                        run whose every test skipped fails too (distribution/run.sh)

TARGET is oracle-distribution | oracle-rs | rs; reports are read from
new-framework/target/<TARGET>/surefire-reports/TEST-*.xml. A TARGET written <MODULE>/<TARGET> reads another runner's
reports, MODULE/target/<TARGET>/surefire-reports: distribution/rs is the distribution tests' runner (distribution/run.sh); old-suite/rs is the old Arquillian suite's (old-suite/run.sh). `check` validates
every module's skip lists.
Status is pass, fail, skip:in-jvm, skip:not-applicable, skip:feature, skip:operator-surface (our skip lists) or skip:upstream (disabled or
aborted by upstream's own code, e.g. an assumption).
"""
import collections
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
MODULE = os.path.join(HERE, "new-framework")
SKIPS = os.path.join(MODULE, "skips")
CATEGORIES = ("in-jvm", "not-applicable", "feature", "operator-surface")
STATUSES = ("pass", "fail") + tuple("skip:" + c for c in CATEGORIES) + ("skip:upstream",)


# Runners whose reports and skip lists this script reads: <MODULE>/target/<TARGET>/surefire-reports, <MODULE>/skips.
MODULES = ("new-framework", "distribution", "old-suite")


def results(target):
    module, _, target = target.rpartition("/")
    module = os.path.join(HERE, module) if module else MODULE
    rows = {}
    for path in sorted(glob.glob(os.path.join(module, "target", target, "surefire-reports", "TEST-*.xml"))):
        for case in ET.parse(path).getroot().iter("testcase"):
            status, message = "pass", ""
            skipped = case.find("skipped")
            problem = case.find("failure") if case.find("failure") is not None else case.find("error")
            if skipped is not None:
                message = skipped.get("message", "")
                category = message.split(":", 1)[0]
                status = "skip:" + category if category in CATEGORIES else "skip:upstream"
            elif problem is not None:
                status = "fail"
                message = (problem.get("message") or problem.get("type") or "").strip()
            rows[(case.get("classname"), case.get("name"))] = (status, message)
    return rows


def tally(rows):
    counts = collections.Counter(status for status, _ in rows.values())
    return [len(rows)] + [counts.get(s, 0) for s in STATUSES]


def print_tally(label_rows):
    header = ["", "tests"] + list(STATUSES)
    table = [header] + [[label] + [str(n) for n in tally(rows)] for label, rows in label_rows]
    widths = [max(len(r[i]) for r in table) for i in range(len(header))]
    for r in table:
        print("  ".join(c.ljust(widths[i]) if i == 0 else c.rjust(widths[i]) for i, c in enumerate(r)))


def check():
    problems = []
    for module in MODULES:
        problems += check_module(os.path.join(HERE, module))
    for p in problems:
        print(p)
    return 1 if problems else 0


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def check_module(module, repo=REPO):
    skips = os.path.join(module, "skips")
    problems = []
    if os.path.isdir(skips):
        for entry in sorted(os.listdir(skips)):
            if os.path.isdir(os.path.join(skips, entry)) and entry not in CATEGORIES:
                problems.append(f"{os.path.relpath(skips, HERE)}/{entry}: unknown category (only {', '.join(CATEGORIES)}; never accepted)")
    for category in CATEGORIES:
        for path in sorted(glob.glob(os.path.join(skips, category, "*.txt"))):
            rel = os.path.relpath(path, HERE)
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            for n, line in enumerate(lines, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                method, _, reason = (p.strip() for p in line.partition("#"))
                where = f"{rel}:{n} {method}"
                if not reason:
                    problems.append(f"{where}: no reason")
                elif category == "not-applicable":
                    m = re.match(r"(tests/upstream/[A-Za-z0-9_/]+\.rs)::([a-z0-9_]+)\b", reason)
                    if not m:
                        problems.append(f"{where}: reason must start with tests/upstream/<file>.rs::<fn>")
                    elif not os.path.isfile(os.path.join(repo, m.group(1))) or \
                            f"fn {m.group(2)}(" not in read(os.path.join(repo, m.group(1))):
                        problems.append(f"{where}: {m.group(0)} does not exist")
    return problems


def gate(target, fail_all_skipped=False):
    rows = results(target)
    failed = sorted(key for key, (status, _) in rows.items() if status == "fail")
    for cls, method in failed:
        print(f"FAIL {cls}#{method}: {rows[(cls, method)][1].splitlines()[0] if rows[(cls, method)][1] else ''}"[:300])
    if not rows:
        print(f"{target}: no test reports, nothing ran")
        return 1
    print(f"{target}: {len(rows)} tests, {len(failed)} failed")
    # Opt-in (distribution/run.sh): a run whose every test skipped proved nothing, e.g. a class that needs
    # an assumption the run did not meet (a database tranche without its Maven profile).
    if fail_all_skipped and not failed and all(status.startswith("skip") for status, _ in rows.values()):
        print(f"{target}: every test was skipped, nothing was verified")
        return 1
    return 1 if failed else 0


def main(argv):
    if len(argv) == 2 and argv[0] == "list":
        for (cls, method), (status, _) in sorted(results(argv[1]).items()):
            print(f"{cls}\t{method}\t{status}")
    elif len(argv) == 3 and argv[0] == "diff":
        a, b = results(argv[1]), results(argv[2])
        for key in sorted(set(a) | set(b)):
            sa, sb = a.get(key, ("-", ""))[0], b.get(key, ("-", ""))[0]
            if sa != sb:
                print(f"{key[0]}#{key[1]}\t{argv[1]}={sa}\t{argv[2]}={sb}")
    elif len(argv) >= 2 and argv[0] == "tally":
        print_tally([(t, results(t)) for t in argv[1:]])
    elif len(argv) == 2 and argv[0] == "packages":
        by_package = collections.defaultdict(dict)
        for (cls, method), value in results(argv[1]).items():
            by_package[cls.rsplit(".", 1)[0].replace("org.keycloak.tests.", "")][(cls, method)] = value
        print_tally(sorted(by_package.items()))
    elif len(argv) in (2, 3) and argv[0] == "failures":
        counts = collections.Counter()
        for status, message in results(argv[1]).values():
            if status == "fail":
                counts[re.sub(r"\d+", "N", message.splitlines()[0] if message else "(no message)")[:200]] += 1
        for message, n in counts.most_common(int(argv[2]) if len(argv) == 3 else 15):
            print(f"{n:5}  {message}")
    elif argv == ["check"]:
        return check()
    elif len(argv) == 2 and argv[0] == "gate":
        return gate(argv[1])
    elif len(argv) == 3 and argv[:1] == ["gate"] and argv[2] == "--fail-all-skipped":
        return gate(argv[1], fail_all_skipped=True)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

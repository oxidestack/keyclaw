"""Tests of upstream-tests/results.py `check` (the skip-list validator) on a throwaway repository.

Run: python3 -m unittest discover -s tools/tests
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[2] / "upstream-tests" / "results.py"
SPEC = importlib.util.spec_from_file_location("upstream_results", TOOL)
results = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(results)

class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.module = self.repo / "upstream-tests" / "distribution"
        self.write("tests/upstream/tracing.rs", "fn tracing_enabled() {}\n")

    def write(self, rel, text):
        p = self.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def skips(self, category, text, cls="JavaOptsScriptTest"):
        self.write(f"upstream-tests/distribution/skips/{category}/{cls}.txt", text)

    def check(self):
        return results.check_module(str(self.module), repo=str(self.repo))

    def test_operator_surface_entry_with_a_written_reason_passes(self):
        self.skips("operator-surface", "# comment\ntestJavaOpts  # the launcher's `Using JAVA_OPTS:` line is not reproduced\n"
                   "testFips  # FIPS provider\n")
        self.assertEqual(self.check(), [])

    def test_operator_surface_entry_without_a_reason_fails(self):
        self.skips("operator-surface", "testJavaOpts\n")
        self.assertIn("no reason", self.check()[0])

    def test_operator_surface_entry_with_an_empty_reason_fails(self):
        self.skips("operator-surface", "testJavaOpts  #   \n")
        self.assertIn("no reason", self.check()[0])

    def test_unknown_category_fails(self):
        self.skips("accepted", "testJavaOpts  # dropped\n")
        problems = self.check()
        self.assertEqual(len(problems), 1)
        self.assertIn("accepted: unknown category", problems[0])
        self.assertIn("never accepted", problems[0])

    def test_feature_and_not_applicable_rules_still_hold(self):
        self.skips("feature", "ok  # provider JARs are not loaded\nbad\n", cls="HttpDistTest")
        self.skips("not-applicable", "ok  # tests/upstream/tracing.rs::tracing_enabled ports it\n"
                   "bad  # not a port\n", cls="TracingDistTest")
        problems = self.check()
        self.assertEqual(len(problems), 2)
        self.assertTrue(all(" bad: " in p for p in problems), problems)

    def test_skipped_report_status_names_the_category(self):
        self.write("upstream-tests/distribution/target/rs/surefire-reports/TEST-x.xml",
                   '<testsuite><testcase classname="JavaOptsScriptTest" name="testJavaOpts">'
                   '<skipped message="operator-surface: dropped"/></testcase></testsuite>')
        rows = results.results(str(self.module) + "/rs")
        self.assertEqual(rows[("JavaOptsScriptTest", "testJavaOpts")][0], "skip:operator-surface")

    def test_the_repository_skip_lists_pass(self):
        self.assertEqual(results.check_module(str(TOOL.parent / "distribution")), [])


if __name__ == "__main__":
    unittest.main()

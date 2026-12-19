"""Tests of tools/layering/modgraph.py on throwaway crates.

Run: python3 -m unittest discover -s tools/tests
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "layering" / "modgraph.py"
MAKEFILE = Path(__file__).resolve().parents[2] / "Makefile"

LAYERS = "low: a\nhigh: b c\n"
BREAKS = "B1 b::x\n"


class Layering(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.src = self.dir / "src"
        self.src.mkdir()
        self.addCleanup(self.tmp.cleanup)

    def write(self, rel, text):
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def crate(self, a_body):
        self.write("src/lib.rs", "pub mod a;\npub mod b;\npub mod c;\n")
        self.write("src/a.rs", a_body)
        self.write("src/b.rs", "pub fn x() {}\npub fn y() {}\n")
        self.write("src/c.rs", "use crate::a::f;\n")
        self.write("layers.txt", LAYERS)
        self.write("breaks.txt", BREAKS)
        self.write("baseline.txt", "uses 1\n")

    def run_tool(self, *extra):
        r = subprocess.run(
            [sys.executable, "-I", str(TOOL), str(self.src), "--layers", str(self.dir / "layers.txt"),
             "--breaks", str(self.dir / "breaks.txt"), *extra],
            capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def gate(self):
        return self.run_tool("--check", str(self.dir / "baseline.txt"))

    def test_passes_at_baseline(self):
        self.crate("pub fn f() {}\nfn g() { crate::b::x(); }\n")
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("1 module edges, 1 uses, 0 unassigned, baseline 1", out)

    def test_fails_when_uses_exceed_baseline(self):
        self.crate("pub fn f() {}\nfn g() { crate::b::x(); crate::b::y(); }\n")
        self.write("breaks.txt", "B1 b\n")
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("rose to 2, baseline 1", out)

    def test_fails_on_a_use_in_no_break(self):
        self.crate("pub fn f() {}\nfn g() { crate::b::x(); crate::b::y(); }\n")
        self.write("baseline.txt", "uses 9\n")
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("1 back-edge uses in no break", out)

    def test_fails_on_a_module_in_no_crate(self):
        self.crate("pub fn f() {}\nfn g() { crate::b::x(); }\n")
        self.write("layers.txt", "low: a\nhigh: b\n")
        code, out = self.gate()
        self.assertEqual(code, 1, out)
        self.assertIn("modules in no crate: c", out)

    def test_downward_use_and_comments_are_not_back_edges(self):
        self.crate("pub fn f() {}\n// crate::b::x();\nfn s() { let _ = \"crate::b::x\"; }\n")
        self.write("baseline.txt", "uses 0\n")
        code, out = self.gate()
        self.assertEqual(code, 0, out)
        self.assertIn("0 module edges, 0 uses", out)

    def test_brief_prints_summary_without_item_paths(self):
        self.crate("pub fn f() {}\nfn g() { crate::b::x(); }\n")
        code, out = self.run_tool("--brief")
        self.assertEqual(code, 0, out)
        self.assertIn("1 module edges point up, 1 uses, 0 unassigned to a break", out)
        self.assertNotIn("b::x\t", out.split("# back-edge weight")[0])

    def test_makefile_wires_the_gate_into_tools_test(self):
        text = MAKEFILE.read_text()
        self.assertIn("layering-check", text)
        line = next(l for l in text.splitlines() if l.startswith("tools-test:"))
        self.assertIn("layering-check", line)


if __name__ == "__main__":
    unittest.main()

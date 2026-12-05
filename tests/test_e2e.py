"""End-to-end (stdlib unittest): capture -> PASS -> tamper FAIL -> badsig FAIL -> anchor."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"


def run(*args):
    return subprocess.run(
        [sys.executable, "-m", "redline.cli", *args],
        cwd=ROOT, capture_output=True, text=True,
    )


class TestE2E(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = Path(self.tmp) / "r.json"

    def capture(self, *extra):
        c = run("capture", "--transcript", str(FIX / "demo.jsonl"),
                "--repo", str(FIX / "repo"), "--out", str(self.out), *extra)
        self.assertEqual(c.returncode, 0, c.stderr)

    def test_capture_verify_pass(self):
        self.capture()
        v = run("verify", str(self.out), "--repo", str(FIX / "repo"))
        self.assertEqual(v.returncode, 0, v.stdout)
        self.assertIn("PASS", v.stdout)

    def test_tamper_fails(self):
        self.capture()
        with open(self.out) as f:
            r = json.load(f)
        r["events"][1]["path"] = "tampered.py"
        t = Path(self.tmp) / "t.json"
        with open(t, "w") as f:
            json.dump(r, f)
        v = run("verify", str(t), "--repo", str(FIX / "repo"))
        self.assertEqual(v.returncode, 1)
        self.assertIn("FAIL", v.stdout)

    def test_badsig_fails(self):
        self.capture()
        with open(self.out) as f:
            r = json.load(f)
        r["signature"]["sig"] = "00" * 64
        t = Path(self.tmp) / "b.json"
        with open(t, "w") as f:
            json.dump(r, f)
        v = run("verify", str(t), "--repo", str(FIX / "repo"))
        self.assertEqual(v.returncode, 1)
        self.assertIn("signature", v.stdout)

    def test_anchor_pass(self):
        # anchor must predate the first event (Nov 1 2026); write it backdated
        anc = Path(self.tmp) / "a.json"
        with open(anc, "w") as f:
            json.dump({"anchored_at": "2026-10-31T00:00:00Z", "genesis_head": "x", "note": "pre"}, f)
        self.capture("--anchor", str(anc))
        v = run("verify", str(self.out), "--repo", str(FIX / "repo"), "--anchor", str(anc))
        self.assertEqual(v.returncode, 0, v.stdout)
        self.assertIn("anchor", v.stdout)

    def test_direction_rules_present(self):
        self.capture()
        with open(self.out) as f:
            r = json.load(f)
        rules = {e["rule"] for e in r["events"]}
        self.assertIn("uturn", rules)
        self.assertIn("veto", rules)


if __name__ == "__main__":
    unittest.main()
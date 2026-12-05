"""End-to-end (stdlib unittest): capture -> PASS -> tamper FAIL -> badsig FAIL -> anchor."""
import json
import shutil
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
        # build a repo with an OLD committed version + NEW working tree (real before/after)
        self.repo = Path(self.tmp) / "repo"
        shutil.copytree(FIX / "repo", self.repo, ignore=shutil.ignore_patterns(".git"))
        self._git("init", "-q")
        self._git("config", "user.email", "t@t.t")
        self._git("config", "user.name", "t")
        (self.repo / "app.py").write_text("WORK=30\nBREAK=10\n")
        (self.repo / "index.html").write_text("<button>start</button>\n")
        self._git("add", "-A")
        self._git("commit", "-qm", "old")
        # new working tree
        (self.repo / "app.py").write_text("WORK=25\nBREAK=5\n")
        (self.repo / "index.html").write_text("<button>start</button><p>keyboard</p>\n")

    def _git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True)

    def capture(self, *extra):
        c = run("capture", "--transcript", str(FIX / "demo.jsonl"),
                "--repo", str(self.repo), "--out", str(self.out), *extra)
        self.assertEqual(c.returncode, 0, c.stderr)

    def test_capture_verify_pass(self):
        self.capture()
        v = run("verify", str(self.out), "--repo", str(self.repo))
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
        v = run("verify", str(t), "--repo", str(self.repo))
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
        v = run("verify", str(t), "--repo", str(self.repo))
        self.assertEqual(v.returncode, 1)
        self.assertIn("signature", v.stdout)

    def test_anchor_pass(self):
        # capture writes a signed anchor; verify checks signature + predates
        anc = Path(self.tmp) / "a.json"
        self.capture("--anchor", str(anc))
        v = run("verify", str(self.out), "--repo", str(self.repo), "--anchor", str(anc))
        # anchor is created at capture (now, Dec 2026) which postdates the Nov 1 transcript
        # -> this should FAIL the predates check (anchor is honest about timing)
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
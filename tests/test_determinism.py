"""Cross-language determinism (stdlib unittest, no external deps).

The browser verifier recomputes the chain with its own SHA-256 + canonical JSON.
If Python and JS disagree, offline verification breaks. This test pins that.
"""
import json
import subprocess
import unittest
from pathlib import Path

from redline.canon import canonical_bytes, sha256_hex, chain_digest, GENESIS
from redline.chain import build_chain

ROOT = Path(__file__).resolve().parent.parent


class TestDeterminism(unittest.TestCase):
    def test_canonical_sha_matches_node(self):
        obj = {"b": 1, "a": [1, 2, {"z": None, "y": True}], "c": "x"}
        py = sha256_hex(canonical_bytes(obj))
        canonical_str = canonical_bytes(obj).decode("utf-8")
        node = (
            "const c=require('crypto');"
            f"process.stdout.write(c.createHash('sha256').update({json.dumps(canonical_str)}).digest('hex'));"
        )
        js = subprocess.run(["node", "-e", node], capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(py, js)

    def test_chain_recompute(self):
        recs = [{"rule": "uturn", "turn_id": 0, "path": "a.py", "evidence": "x"}]
        chained, head = build_chain(recs)
        prev = GENESIS
        for r in chained:
            body = {k: v for k, v in r.items() if k != "digest"}
            self.assertEqual(chain_digest(prev, body), r["digest"])
            prev = r["digest"]
        self.assertEqual(head, prev)


if __name__ == "__main__":
    unittest.main()
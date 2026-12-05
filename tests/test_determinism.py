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

    def test_ed25519_rfc8032_vector1(self):
        # RFC 8032 test vector 1 (empty message)
        from redline.chain import keypair, sign, verify, _encodepoint
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pub, _ = keypair(seed)
        self.assertEqual(pub.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = sign(seed, b"")[1]
        self.assertEqual(sig.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
            "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(verify(pub, sig, b""))
        self.assertFalse(verify(pub, sig, b"x"))


if __name__ == "__main__":
    unittest.main()
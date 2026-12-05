"""Optional genesis pre-anchor: a published commitment at session start.

Fix from red team: fabricating a whole transcript must cost a real, published
pre-commitment. The anchor file pins the genesis head before the work exists.
"""
import hashlib
import json
import os
from datetime import datetime, timezone


def anchor_genesis(path: str, genesis_head: str, note: str = "", seed: bytes = None) -> dict:
    """Write a SIGNED anchor record. The signature prevents silent backdating/tampering."""
    from .chain import sign_head
    rec = {
        "anchored_at": datetime.now(timezone.utc).isoformat(),
        "genesis_head": genesis_head,
        "note": note,
    }
    blob = json.dumps(rec, sort_keys=True).encode("utf-8")
    rec["anchor_digest"] = hashlib.sha256(blob).hexdigest()
    if seed is not None:
        alg, pub, sig = sign_head(rec["anchor_digest"], seed)
        rec["signature"] = {"alg": alg, "pubkey": pub, "sig": sig}
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2, sort_keys=True)
    return rec


def load_anchor(path: str):
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
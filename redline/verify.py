"""Offline verification. No LLM, no network, no account.

Exit codes: 0 PASS, 1 FAIL, 2 input error.
"""
import json
import sys

from .chain import verify_chain, verify_head
from .redact import HONEST_LIMITATION
from .canon import sha256_obj


def verify_receipt(receipt: dict, repo=None, anchor=None) -> dict:
    result = {"verdict": "PASS", "checks": {}, "limitation": HONEST_LIMITATION}

    # 1. schema
    if receipt.get("schema") != "redline.receipt/1":
        result["verdict"] = "FAIL"
        result["checks"]["schema"] = "bad schema"
        return result
    result["checks"]["schema"] = "ok"

    # 2. chain
    records = receipt.get("events", [])
    ok, idx, why = verify_chain(records)
    result["checks"]["chain"] = "ok" if ok else f"broken at {idx} ({why})"
    if not ok:
        result["verdict"] = "FAIL"
        return result

    # 3. signature
    sig = receipt.get("signature", {})
    head = receipt.get("head_digest")
    if not (isinstance(head, str) and len(head) == 64 and all(c in "0123456789abcdef" for c in head)):
        result["verdict"] = "FAIL"
        result["checks"]["head_digest"] = "missing or malformed"
        return result
    result["checks"]["head_digest"] = "ok"
    sig_ok = verify_head(sig.get("pubkey", ""), sig.get("sig", ""), head)
    result["checks"]["signature"] = "ok" if sig_ok else "invalid"
    if not sig_ok:
        result["verdict"] = "FAIL"
        return result
    result["checks"]["pubkey"] = (sig.get("pubkey", "") or "")[:16] + "..."

    # 4. anchor (if present): signed + predates first event
    if anchor is not None:
        from .chain import verify_head as _verify_head
        asig = anchor.get("signature") or {}
        if not _verify_head(asig.get("pubkey", ""), asig.get("sig", ""), anchor.get("anchor_digest", "")):
            result["checks"]["anchor"] = "anchor signature invalid"
            result["verdict"] = "FAIL"
            return result
        first_ts = records[0].get("ts") if records else ""
        anchored_at = anchor.get("anchored_at", "")
        if first_ts and anchored_at[:10] > first_ts[:10]:
            result["checks"]["anchor"] = "anchor postdates first event"
            result["verdict"] = "FAIL"
            return result
        result["checks"]["anchor"] = "ok (signed, predates first event)"
    else:
        result["checks"]["anchor"] = "not anchored"

    # 5. base-blob binding (if repo given)
    if repo is not None:
        from .bind import blob_sha_at
        bad = 0
        for rec in records:
            rule = rec.get("rule")
            p = rec.get("path")
            b = rec.get("before_sha")
            a = rec.get("after_sha")
            if rule == "veto":
                continue
            # direction events must bind to a real change
            if not p or not b or not a:
                bad += 1
                continue
            if b == a:
                bad += 1
                continue
            if blob_sha_at(repo, "HEAD", p) not in (a, b) and blob_sha_at(repo, ":0", p) not in (a, b):
                bad += 1
        result["checks"]["base_blob"] = "ok" if bad == 0 else f"{bad} unbound"
        if bad:
            result["verdict"] = "FAIL"
            return result
    else:
        result["checks"]["base_blob"] = "skipped (no repo)"

    # 6. direction-claim guard: require >=1 evidence-bearing direction event
    direction = [r for r in records if r.get("rule") != "veto" and r.get("evidence") and r.get("checker_evidence", True)]
    result["checks"]["direction_events"] = len(direction)
    if not direction:
        result["verdict"] = "FAIL"
        result["checks"]["direction"] = "no evidence-bearing direction event"
        return result
    result["summary"] = _summary(records)
    return result


def _summary(records):
    by_rule = {}
    for r in records:
        by_rule[r["rule"]] = by_rule.get(r["rule"], 0) + 1
    return by_rule


def main(argv=None):
    argv = argv or sys.argv[1:]
    if not argv:
        print("usage: redline verify <receipt.json> [--repo DIR] [--anchor FILE]")
        return 2
    path = argv[0]
    repo = None
    anchor = None
    if "--repo" in argv:
        repo = argv[argv.index("--repo") + 1]
    if "--anchor" in argv:
        anchor_path = argv[argv.index("--anchor") + 1]
        from .anchor import load_anchor
        anchor = load_anchor(anchor_path)
    try:
        with open(path, "r", encoding="utf-8") as f:
            receipt = json.load(f)
    except Exception as e:
        print(f"FAIL: cannot read receipt: {e}")
        return 2
    res = verify_receipt(receipt, repo=repo, anchor=anchor)
    print(f"{res['verdict']}  {res['checks']}")
    if res.get("summary"):
        print(f"direction events by rule: {res['summary']}")
    print(f"\n{res['limitation']}")
    return 0 if res["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
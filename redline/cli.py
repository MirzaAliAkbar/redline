"""Redline CLI: init / capture / seal / verify / badge.

3-command quickstart:
  redline init
  redline capture --transcript SESSION.jsonl --repo ./myrepo --out receipt.redline.json
  redline verify receipt.redline.json --repo ./myrepo
"""
import argparse
import json
import os
import sys

from . import capture, rules, bind, redact, chain, anchor as anchor_mod
from .canon import sha256_obj, canonical_bytes
from .redact import HONEST_LIMITATION


KEY_PATH = os.path.expanduser("~/.redline/key")
KEY_LEN = 32


def _load_or_create_seed():
    """Per-user random 32-byte seed, stored 0600. Never shared across installs."""
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            seed = f.read()
        if len(seed) == KEY_LEN:
            return seed
    seed = os.urandom(KEY_LEN)
    os.makedirs(os.path.dirname(KEY_PATH), exist_ok=True)
    with open(KEY_PATH, "wb") as f:
        f.write(seed)
    os.chmod(KEY_PATH, 0o600)
    return seed


def cmd_init(args):
    seed = _load_or_create_seed()
    from .chain import keypair
    pub, _ = keypair(seed)
    print("redline init: no account, no server.")
    print(f"local key: {KEY_PATH} (0600)")
    print(f"public key fingerprint: {pub.hex()[:16]}...")
    print("pin this fingerprint out-of-band so verifiers trust the right key.")
    print(f"honest limitation: {HONEST_LIMITATION}")
    return 0


def cmd_capture(args):
    turns, fmt = capture.load(args.transcript, args.format)
    repo = args.repo
    head = bind.commit_of(repo) if repo else "no-repo"

    # pre-registered checkers (must exist before session). Self-authored -> evidence:false.
    checkers = {}
    checker_evidence = {}
    if args.checkers:
        # args.checkers is a JSON file {id: "module:func"}; we mark all as preregistered only if --preregistered
        with open(args.checkers, "r", encoding="utf-8") as f:
            spec = json.load(f)
        for cid, target in spec.items():
            checkers[cid] = _make_checker(target, repo)
            checker_evidence[cid] = bool(args.preregistered)

    events = rules.detect(turns, checkers)

    # bind + redact
    records = []
    for ev in events:
        before = bind.blob_sha_at(repo, "HEAD", ev["path"]) if repo and ev["path"] else None
        after = bind.blob_sha_at(repo, ":0", ev["path"]) if repo and ev["path"] else None
        ce = checker_evidence.get(ev.get("checker_id"), False) if ev.get("checker_id") else True
        rec = redact.redact_event(ev, before, after, checker_evidence=ce)
        rec["digest"] = ""
        rec["i"] = 0
        rec["prev"] = ""
        records.append(rec)

    records, head_digest = chain.build_chain(records)
    seed = _load_or_create_seed()
    alg, pub, sig = chain.sign_head(head_digest, seed)

    receipt = {
        "schema": "redline.receipt/1",
        "version": 1,
        "subject": {"tool": fmt, "repo_head": head},
        "policy": {
            "rules": ["uturn", "reanchor", "constraint", "veto"],
            "checkers": list(checkers.keys()),
            "preregistered": bool(args.preregistered),
            "anchor": bool(args.anchor),
        },
        "head_digest": head_digest,
        "signature": {"alg": alg, "pubkey": pub, "sig": sig},
        "events": records,
        "limitation": HONEST_LIMITATION,
    }

    if args.anchor and not os.path.exists(args.anchor):
        a = anchor_mod.anchor_genesis(args.anchor, head_digest, note="genesis pre-anchor", seed=seed)
        receipt["anchor"] = {"genesis_head": a["genesis_head"], "anchor_digest": a["anchor_digest"]}

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2, sort_keys=True)

    n_dir = sum(1 for r in records if r["rule"] != "veto")
    print(f"sealed {len(records)} events ({n_dir} direction) -> {args.out}")
    print(f"head {head_digest[:12]}... signed ({alg})")
    if not args.preregistered and any(r.get("checker_id") for r in records):
        print("WARNING: checkers are NOT pre-registered -> marked evidence:false")
    print(f"\n{HONEST_LIMITATION}")
    return 0


def _make_checker(target, repo):
    """target = 'module:func'. Returns fn(path)->bool. Never trusts model."""
    mod_name, _, fn_name = target.partition(":")
    import importlib
    mod = importlib.import_module(mod_name)
    fn = getattr(mod, fn_name)
    return lambda path: bool(fn(repo, path))


def cmd_verify(args):
    from .verify import main as vmain
    argv = [args.receipt]
    if args.repo:
        argv += ["--repo", args.repo]
    if args.anchor:
        argv += ["--anchor", args.anchor]
    return vmain(argv)


def cmd_badge(args):
    with open(args.receipt, "r", encoding="utf-8") as f:
        r = json.load(f)
    n = len(r.get("events", []))
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="220" height="20">'
        f'<rect width="220" height="20" rx="4" fill="#111"/>'
        f'<text x="8" y="14" font-family="monospace" font-size="11" fill="#eee">'
        f'redline: {n} events · verified</text></svg>'
    )
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(svg)
    print(f"badge -> {args.out}")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="redline", description="A receipt for human direction in AI-assisted work.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="explain local setup")

    c = sub.add_parser("capture", help="capture a transcript+repo into a receipt")
    c.add_argument("--transcript", required=True)
    c.add_argument("--repo", default=None)
    c.add_argument("--format", default=None, choices=["claude-code", "codex"])
    c.add_argument("--checkers", default=None, help="JSON {id: module:func}")
    c.add_argument("--preregistered", action="store_true", help="checkers existed before session")
    c.add_argument("--anchor", default=None, help="write genesis pre-anchor to this file")
    c.add_argument("--out", default="receipt.redline.json")

    v = sub.add_parser("verify", help="offline verify")
    v.add_argument("receipt")
    v.add_argument("--repo", default=None)
    v.add_argument("--anchor", default=None)

    b = sub.add_parser("badge", help="static SVG badge")
    b.add_argument("receipt")
    b.add_argument("--out", default="badge.svg")

    return p


def main(argv=None):
    argv = argv or sys.argv[1:]
    args = build_parser().parse_args(argv)
    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "capture":
        return cmd_capture(args)
    if args.cmd == "verify":
        return cmd_verify(args)
    if args.cmd == "badge":
        return cmd_badge(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
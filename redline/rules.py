"""The 4 deterministic direction rules. NO model. Ordering + path overlap + bytes.

Each rule returns zero or more direction events. An event is a dict:
  {rule, turn_id, ts, path, before_hint, after_hint, checker_id?, evidence}
`evidence` is a short machine-checkable string (never content).
"""
import re

PATH_RE = re.compile(r"[\w./-]+\.[A-Za-z0-9]+")  # crude path/symbol with extension


def _paths_overlap(a: str, b: str) -> bool:
    a = a.replace("\\", "/").strip()
    b = b.replace("\\", "/").strip()
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def _paths_in_text(text: str) -> list:
    return PATH_RE.findall(text or "")


def rule_uturn(turns):
    """1. U-turn: user turn at t, then a write on a path the assistant touched
    BEFORE t. Ordering + path overlap. (Byte inequality checked at bind time.)"""
    events = []
    prior_assistant_paths = set()
    for t in turns:
        if t.role == "assistant":
            for op in t.ops:
                prior_assistant_paths.add(op.path)
        elif t.role == "user":
            hit = None
            for op in _ops_after(turns, t.turn_id):
                for p in prior_assistant_paths:
                    if _paths_overlap(p, op.path):
                        hit = op
                        break
                if hit:
                    break
            if hit:
                events.append({
                    "rule": "uturn",
                    "turn_id": t.turn_id,
                    "ts": t.ts,
                    "path": hit.path,
                    "evidence": "user_turn_then_write_on_prior_path",
                })
    return events


def rule_reanchor(turns, window=6):
    """2. Re-anchor: user turn names a path/symbol not in any prior assistant
    payload, followed within `window` ops by a write touching it."""
    events = []
    seen_assistant_paths = set()
    op_count = 0
    for t in turns:
        if t.role == "assistant":
            for op in t.ops:
                seen_assistant_paths.add(op.path)
                op_count += 1
        elif t.role == "user":
            named = _paths_in_text(t.text)
            novel = [p for p in named if not any(_paths_overlap(p, s) for s in seen_assistant_paths)]
            if not novel:
                continue
            start = op_count
            hit = None
            for op in _ops_after(turns, t.turn_id):
                op_count += 1
                if op_count - start > window:
                    break
                for p in novel:
                    if _paths_overlap(p, op.path):
                        hit = op
                        break
                if hit:
                    break
            if hit:
                events.append({
                    "rule": "reanchor",
                    "turn_id": t.turn_id,
                    "ts": t.ts,
                    "path": hit.path,
                    "evidence": "user_named_novel_path_then_write",
                })
    return events


def rule_constraint(turns, checkers):
    """3. Constraint injection: user turn precedes a write satisfying a
    PRE-REGISTERED checker the prior failed. checkers: {id: callable(bytes)->bool}.
    Self-authored checkers are marked evidence:false by the caller."""
    events = []
    for t in turns:
        if t.role != "user":
            continue
        later = _first_op_after(turns, t.turn_id)
        if later is None:
            continue
        for cid, fn in checkers.items():
            try:
                ok = fn(later.path)
            except Exception:
                ok = False
            if ok:
                events.append({
                    "rule": "constraint",
                    "turn_id": t.turn_id,
                    "ts": t.ts,
                    "path": later.path,
                    "checker_id": cid,
                    "evidence": "pre_registered_checker_satisfied",
                })
    return events


def rule_veto(turns):
    """4. Veto-only: user turn followed by NO write before stop."""
    events = []
    for t in turns:
        if t.role != "user":
            continue
        if _first_op_after(turns, t.turn_id) is None:
            events.append({
                "rule": "veto",
                "turn_id": t.turn_id,
                "ts": t.ts,
                "path": "",
                "evidence": "user_turn_no_following_write",
            })
    return events


def _ops_after(turns, turn_id):
    """All ops in turns after turn_id, in order."""
    for t in turns:
        if t.turn_id > turn_id:
            for op in t.ops:
                yield op


def _first_op_after(turns, turn_id):
    for op in _ops_after(turns, turn_id):
        return op
    return None


def detect(turns, checkers=None):
    checkers = checkers or {}
    ev = []
    ev += rule_uturn(turns)
    ev += rule_reanchor(turns)
    ev += rule_constraint(turns, checkers)
    ev += rule_veto(turns)
    ev.sort(key=lambda e: (e["turn_id"], e["rule"]))
    return ev
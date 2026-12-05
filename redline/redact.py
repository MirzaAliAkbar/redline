"""Redaction: strip content, keep hashes + metadata. Chain is over redacted records."""
import re

HONEST_LIMITATION = (
    "Redline proves a human turn structurally preceded and changed this artifact. "
    "It does not prove the turn was sincere, informed, or that the human understood "
    "what they rejected. Forgery is made expensive, not impossible. "
    "This receipt makes your process legible and checkable; it does not prove you wrote it."
)


def redact_event(ev: dict, before_sha, after_sha, checker_evidence=True) -> dict:
    rec = {
        "rule": ev["rule"],
        "turn_id": ev["turn_id"],
        "ts": _redact_ts(ev.get("ts", "")),
        "path": _redact_path(ev.get("path", "")),
        "before_sha": before_sha,
        "after_sha": after_sha,
        "evidence": ev.get("evidence", ""),
    }
    if ev.get("checker_id"):
        rec["checker_id"] = ev["checker_id"]
        rec["checker_evidence"] = bool(checker_evidence)
    return rec


def _redact_ts(ts: str) -> str:
    """Keep date, drop time-of-day precision to reduce re-identification."""
    if not ts:
        return ""
    m = re.match(r"(\d{4}-\d{2}-\d{2})", ts)
    return m.group(1) if m else "redacted"


def _redact_path(path: str) -> str:
    """Keep basename + extension; drop absolute dirs / usernames."""
    if not path:
        return ""
    p = path.replace("\\", "/")
    base = p.rsplit("/", 1)[-1]
    return base if base else "redacted"
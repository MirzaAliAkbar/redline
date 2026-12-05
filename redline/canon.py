"""Canonical JSON + SHA-256 helpers. Deterministic across runs and languages."""
import hashlib
import json

GENESIS = "0" * 64


def canonical_bytes(obj) -> bytes:
    """Canonical JSON: sorted keys, no whitespace, UTF-8. Stable across runs."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_obj(obj) -> str:
    return sha256_hex(canonical_bytes(obj))


def chain_digest(prev: str, record: dict) -> str:
    """digest_i = SHA256(prev || canonical(record))."""
    return sha256_hex(prev.encode("ascii") + canonical_bytes(record))
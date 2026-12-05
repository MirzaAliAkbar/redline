"""Hash chain over redacted records + self-contained Ed25519 (RFC 8032).

Zero dependencies. Sign and verify both implemented here so the trust path
needs no network, no account, no third-party crypto package.
"""
import hashlib
from .canon import chain_digest, GENESIS

# --- Ed25519 (RFC 8032), pure python ---
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_By = 4 * pow(5, _P - 2, _P) % _P
_Bx = _xrecover(_By)
_B = (_Bx, _By)


def _add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    k = _D * x1 * x2 * y1 * y2 % _P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + k, _P - 2, _P) % _P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - k, _P - 2, _P) % _P
    return (x3, y3)


def _scalarmult(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        e >>= 1
    return Q


def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decodepoint(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _xrecover(y)
    if x & 1 != sign:
        x = _P - x
    return (x, y)


def _sha512(b):
    return hashlib.sha512(b).digest()


def keypair(seed: bytes):
    h = _sha512(seed)
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    a = int.from_bytes(bytes(a), "little")
    A = _scalarmult(_B, a)
    return _encodepoint(A), (h, a, A)


def sign(seed: bytes, msg: bytes):
    pub, (h, a, A) = keypair(seed)
    r = int.from_bytes(_sha512(h[32:] + msg), "little") % _L
    R = _scalarmult(_B, r)
    k = int.from_bytes(_sha512(_encodepoint(R) + pub + msg), "little") % _L
    S = (r + k * a) % _L
    return pub, _encodepoint(R) + S.to_bytes(32, "little")


def verify(pub: bytes, sig: bytes, msg: bytes) -> bool:
    if len(sig) != 64:
        return False
    R = _decodepoint(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    if S >= _L:
        return False
    A = _decodepoint(pub)
    k = int.from_bytes(_sha512(sig[:32] + pub + msg), "little") % _L
    left = _scalarmult(_B, S)
    right = _add(R, _scalarmult(A, k))
    return left == right


# --- Chain ---
def build_chain(records):
    out = []
    prev = GENESIS
    for i, rec in enumerate(records):
        rec = {k: v for k, v in rec.items() if k not in ("digest", "i", "prev")}
        rec["i"] = i
        rec["prev"] = prev
        d = chain_digest(prev, rec)
        rec["digest"] = d
        out.append(rec)
        prev = d
    return out, prev


def verify_chain(records):
    prev = GENESIS
    for i, rec in enumerate(records):
        if rec.get("i") != i:
            return False, i, "index"
        if rec.get("prev") != prev:
            return False, i, "prev"
        body = {k: v for k, v in rec.items() if k != "digest"}
        if chain_digest(prev, body) != rec.get("digest"):
            return False, i, "digest"
        prev = rec["digest"]
    return True, len(records), "ok"


def sign_head(head_digest: str, seed: bytes):
    """Sign head_digest with the given per-user seed. Returns (alg, pubkey_hex, sig_hex)."""
    pub, sig = sign(seed, head_digest.encode("ascii"))
    return "ed25519", pub.hex(), sig.hex()


def verify_head(pubkey_hex: str, sig_hex: str, head_digest: str) -> bool:
    try:
        return verify(bytes.fromhex(pubkey_hex), bytes.fromhex(sig_hex), head_digest.encode("ascii"))
    except Exception:
        return False
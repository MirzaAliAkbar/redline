# Redline

**A receipt for human direction in AI-assisted work.**

Redline is a local, offline, account-free tool that records *how* you steered an AI
coding agent — the rejections, redirections, and rewrites — and produces a signed,
hash-chained receipt a non-technical third party can verify **with the Wi-Fi off**.

- **No LLM in the trust path.** A model being wrong cannot break verification.
- **Offline + account-free.** Verification is a single binary or a single HTML file.
- **Honest by design.** It makes your process *legible and checkable*. It does **not**
  prove you wrote it, and it says so on every receipt.

> **Honest limitation (printed in-product):** Redline proves a human turn structurally
> preceded and changed this artifact. It does not prove the turn was sincere, informed,
> or that the human understood what they rejected. Forgery is made expensive, not
> impossible. This receipt makes your process legible and checkable; it does not prove
> you wrote it.

## Quickstart (3 commands)

Requires Python 3.10+ and git. No `pip install` needed — stdlib only.

```bash
git clone <this-repo> && cd redline
python3 -m redline.cli capture --transcript tests/fixtures/demo.jsonl --repo tests/fixtures/repo --out receipt.redline.json
python3 -m redline.cli verify receipt.redline.json --repo tests/fixtures/repo
```

You should see `PASS` with a per-rule breakdown and the honest limitation.

Verify in the browser (no account, no network): open `web/verify.html` from `file://`
and drop `receipt.redline.json` on it. The browser recomputes the SHA-256 hash chain
offline and checks structure; full Ed25519 signature verification is done by the CLI
(`redline verify`), and the browser shows the pubkey fingerprint to pin out-of-band.

## What the 10-second demo shows

A reviewer opens a link / drops a receipt and sees:

```
14 hours, 6 days, 47 prompts, 12 rejections, 3 rewrites
[ Verify ] → unmodified since signing, no account required
```

## The 4 deterministic rules (no model)

1. **U-turn** — a user turn, then a write on a path the assistant touched *before* it.
2. **Re-anchor** — a user turn names a new path/symbol, then a write touches it.
3. **Constraint injection** — a user turn precedes a write satisfying a *pre-registered*
   deterministic checker (self-authored checkers are marked `evidence:false`).
4. **Veto-only** — a user turn with no following write.

## Install (optional)

```bash
python3 -m pip install -e .        # if you have pip
redline --help
```

Without pip, use `python3 -m redline.cli ...` everywhere.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Includes a cross-language determinism test (Python SHA-256 + canonical JSON must match
the browser verifier) and end-to-end capture/verify/tamper/badsig/anchor tests.

## Why this exists (vs bylines / C2PA / GitHub attestations)

- **bylines** proves a transcript *reproduces* an artifact and **explicitly disclaims
  human presence**. Redline's claim *is* direction.
- **C2PA** is media provenance, online-rooted, needs a signing credential.
- **GitHub attestations** are build provenance (SLSA), OIDC-bound.

Redline is the missing layer: per-turn human direction, offline, account-free, no model.

## License

MIT. See `LICENSE`.
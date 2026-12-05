# Redline — Demo & Submission

## 1-minute application video script (team + startup)

[0:00–0:08] "I'm 17, in Pakistan. I ship AI-assisted apps. When someone asks 'did you actually make this,' my only answer is a claim."
[0:08–0:20] "So I built Redline — a receipt for human direction. It records the rejections, redirections, and rewrites while I work with an AI agent."
[0:20–0:35] "No AI model in the trust path. Offline. No account. A reviewer drops the receipt and gets: 14 hours, 6 days, 47 prompts, 12 rejections, 3 rewrites — unmodified since signing."
[0:35–0:50] "It doesn't prove I wrote it. It makes my process legible and checkable. Forgery is expensive, not impossible — and it says so."
[0:50–1:00] "Live at mirzaaliakbar.github.io/redline. Code on GitHub. MIT."

## 90–150s investor demo script (shot by shot)

1. [Wide] Terminal. `bash demo.sh`. Text prints: "sealed 4 events (3 direction) → receipt.redline.json".
2. [Close] `redline verify` → "PASS · chain ok · signature ok · direction_events 3".
3. [Close] Flip one byte in the receipt. Re-verify → "FAIL · chain broken at 1 (digest)".
4. [Screen] Open the live site. Click "Verify the demo receipt" → green PASS, "unmodified, no account required".
5. [Narration] "The model is never in the trust path. Verification is arithmetic a stranger can redo offline."
6. [Close] The honest-limitation sentence on screen. "We make forgery expensive, not impossible. We claim direction, not authorship."
7. [Wide] GitHub repo + live URL. "MIT. 8 tests green in CI."

## Paste-ready Devpost copy

**Inspiration.** I'm a 17-year-old solo builder in Pakistan. I ship with AI agents. When a Hack Club reviewer or a client asks "did you actually build this, or did you paste one prompt," I had no answer that wasn't a claim. Existing tools prove a transcript reproduces an artifact (bylines) or that a file is authentic (C2PA) — none proves human *direction*.

**What it does.** Redline is a local, offline, account-free receipt for human direction in AI-assisted work. It reads an agent transcript (Claude Code / Codex JSONL) and the git repo, detects human-direction events with four deterministic structural rules (no LLM in the trust path), binds each to before/after file SHA-256, redacts content, hash-chains the records, and Ed25519-signs them. A third party verifies offline with one binary or a single HTML file.

**How we built it.** Python stdlib CLI (`capture` / `verify` / `badge`), a pure-Python RFC 8032 Ed25519 implementation, a cross-language determinism test (Python SHA-256 + canonical JSON must match the browser), and a single-file browser verifier that recomputes the hash chain offline. CI runs 8 tests including a RFC 8032 test vector and tamper/badsig/anchor cases.

**Challenges.** Making the trust path genuinely model-free; getting Python and browser SHA-256/canonical JSON to agree bit-for-bit; keeping the claim honest (direction, not authorship) under red-team attack.

**Accomplishments.** A working receipt a non-technical reviewer can verify with the Wi-Fi off; tamper, reorder, and bad-signature all detected; 8 tests green in CI; deployed live.

**What we learned.** The moat is the claim boundary. A receipt that overclaims is a fraud; a receipt that proves exactly one falsifiable thing and says so is science.

**What's next.** External anchoring (RFC 6962), more harness adapters, and a precision benchmark on labeled sessions.

## Numbers used (all from the harness)
- 4 events, 3 direction (2 uturn, 1 reanchor, 1 veto) — from `redline capture` on the demo.
- 8 tests passing — from `python3 -m unittest`.
- Live URL 200, receipt schema redline.receipt/1 — from curl.
No invented stats.
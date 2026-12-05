"""Transcript adapters: Claude Code and Codex JSONL -> normalized turns + ops.

A "turn" is a user message (human direction candidate).
An "op" is a write/edit/apply_patch attributed to the assistant, with a path.
We never trust content for the trust path; we only use ordering + paths + bytes.
"""
import json
from dataclasses import dataclass, field


@dataclass
class Turn:
    turn_id: int
    ts: str
    role: str  # "user" | "assistant"
    text: str = ""
    ops: list = field(default_factory=list)  # list of {path, tool}


@dataclass
class Op:
    path: str
    tool: str
    ts: str


def _iter_jsonl(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def _extract_text(msg) -> str:
    if msg is None:
        return ""
    content = msg.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for b in content:
            if isinstance(b, dict) and b.get("type") == "text":
                parts.append(b.get("text", ""))
        return "\n".join(parts)
    return ""


def _extract_tool_paths(msg) -> list:
    """Best-effort: pull file paths out of tool_use blocks (no content trust)."""
    paths = []
    content = (msg or {}).get("content")
    if not isinstance(content, list):
        return paths
    for b in content:
        if not isinstance(b, dict):
            continue
        if b.get("type") != "tool_use":
            continue
        name = b.get("name", "")
        inp = b.get("input") or {}
        p = None
        if isinstance(inp, dict):
            p = inp.get("file_path") or inp.get("path") or inp.get("filePath")
        if p:
            paths.append({"path": p, "tool": name})
    return paths


def load_claude_code(path):
    turns = []
    tid = 0
    for rec in _iter_jsonl(path):
        m = rec.get("message") or {}
        role = m.get("role")
        if role not in ("user", "assistant"):
            continue
        ts = rec.get("timestamp", "")
        text = _extract_text(m)
        tool_paths = _extract_tool_paths(m)
        turns.append(
            Turn(turn_id=tid, ts=ts, role=role, text=text,
                 ops=[Op(p["path"], p["tool"], ts) for p in tool_paths])
        )
        tid += 1
    return turns


def load_codex(path):
    """Codex rollout JSONL: a simpler {type, payload} shape. Best-effort."""
    turns = []
    tid = 0
    for rec in _iter_jsonl(path):
        t = rec.get("type")
        ts = rec.get("timestamp", "")
        if t == "message":
            m = rec.get("payload") or {}
            role = m.get("role")
            if role not in ("user", "assistant"):
                continue
            text = _extract_text(m)
            turns.append(Turn(turn_id=tid, ts=ts, role=role, text=text, ops=[]))
            tid += 1
        elif t in ("function_call", "tool_use"):
            m = rec.get("payload") or {}
            name = m.get("name", "")
            args = m.get("arguments") or m.get("input") or {}
            p = None
            if isinstance(args, dict):
                p = args.get("file_path") or args.get("path")
            elif isinstance(args, str):
                p = args
            if p and turns:
                turns[-1].ops.append(Op(p, name, ts))
    return turns


def detect_format(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        first = f.readline()
    try:
        rec = json.loads(first)
    except Exception:
        return "claude-code"
    if "message" in rec:
        return "claude-code"
    if "type" in rec and "payload" in rec:
        return "codex"
    return "claude-code"


def load(path, fmt=None):
    fmt = fmt or detect_format(path)
    if fmt == "codex":
        return load_codex(path), fmt
    return load_claude_code(path), fmt
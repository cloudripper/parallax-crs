"""What a model round did, for the rounds after it (cross-round memory).

Each finder round is a fresh `claude -p` session: it starts with the cards
and the known bugs and nothing else, so every round re-learns the code:
about 67% of the files a later round reads have already been read by an
earlier round of the same harness. The digest is computed from
the round's stream-json log, with no model involved:

    read      the files the round read, with the line ranges (Read, sed -n,
              head/tail/cat)
    ran       harness or PoV runs it made, and whether the output showed a
              sanitizer report
    wrote     the files it wrote (crafted inputs, scripts)
    last      its last words, when it got to say any (a round stopped at its
              budget usually did not)

render() turns the digests into a bounded prompt block, newest round first.
The agent's own notes (its notes.md: what it ruled out, what to try next)
go in beside it, from notes_tail().
"""
from __future__ import annotations

import json
import re
from pathlib import Path

MAX_FILES = 12
MAX_RUNS = 8
MAX_WRITES = 8
LAST_CHARS = 300
BLOCK_CHARS = 5000          # ~1,250 tokens for the whole block
NOTES_CHARS = 2000

_CRASH_RE = re.compile(r"ERROR: (Address|Memory|Undefined|Leak)Sanitizer|runtime error:|"
                       r"SUMMARY: \w+Sanitizer|deadly signal")
# the harness actually executed an input (libFuzzer's single-input mode), or
# libCRS / our tools reported a PoV outcome
_EXEC_RE = re.compile(r"Executed \S+ in \d+ ms|^Running: |\bpov (crashed|did not crash)|"
                      r"\"(outcome|status)\": \"(crash|no-crash|not_a_crash|confirmed|rejected)", re.M)
_SED_RE = re.compile(r"\bsed\s+-n\s+['\"]?(\d+),(\d+)p['\"]?\s+(\S+)")
_HEADTAIL_RE = re.compile(r"\b(head|tail|cat|nl)\b(?:\s+-n\s*\d+|\s+-\d+)?\s+(/\S+)")


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(b.get("text", "") for b in content if isinstance(b, dict))
    return ""


def _is_run(cmd: str, result: str) -> bool:
    """The command ran an input: the output says so, not the command name
    (`which crs-fuzz` and `crs-fuzz --help` are not runs)."""
    if re.search(r"--help\b|^\s*(which|ls|type)\b", cmd):
        return False
    return bool(_EXEC_RE.search(result) or _CRASH_RE.search(result))


def digest(log: Path, *, harness: str = "", round_no: int = 0) -> dict:
    """The round's digest; empty fields when the log is missing or unreadable."""
    reads: dict = {}
    runs, writes, calls = [], [], {}
    last = ""
    try:
        lines = Path(log).read_text(errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        m = e.get("message") or {}
        if e.get("type") == "assistant":
            for b in m.get("content") or []:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "text" and b.get("text", "").strip():
                    last = b["text"].strip()
                if b.get("type") != "tool_use":
                    continue
                inp, name = b.get("input") or {}, b.get("name")
                calls[b.get("id")] = (name, inp)
                if name == "Read" and inp.get("file_path"):
                    off = int(inp.get("offset") or 1)
                    lim = int(inp.get("limit") or 0)
                    reads.setdefault(inp["file_path"], []).append([off, off + lim - 1] if lim else None)
                elif name in ("Write", "Edit") and inp.get("file_path"):
                    if inp["file_path"] not in writes:
                        writes.append(inp["file_path"])
                elif name == "Bash":
                    cmd = inp.get("command", "")
                    for s in _SED_RE.finditer(cmd):
                        reads.setdefault(s.group(3), []).append([int(s.group(1)), int(s.group(2))])
                    for h in _HEADTAIL_RE.finditer(cmd):
                        reads.setdefault(h.group(2), []).append(None)
        elif e.get("type") == "user":
            for b in m.get("content") or []:
                if not (isinstance(b, dict) and b.get("type") == "tool_result"):
                    continue
                name, inp = calls.get(b.get("tool_use_id"), (None, {}))
                out = _text(b.get("content"))
                if name == "Bash" and _is_run(inp.get("command", ""), out):
                    runs.append({"cmd": inp.get("command", "").strip()[:160],
                                 "crashed": bool(_CRASH_RE.search(out))})
    files = sorted(reads.items(), key=lambda kv: -len(kv[1]))[:MAX_FILES]
    return {"round": round_no,
            "read": [{"file": f, "times": len(r), "ranges": _merge([x for x in r if x])}
                     for f, r in files],
            "files_read": len(reads),
            "ran": runs[-MAX_RUNS:], "runs": len(runs), "crashes": sum(r["crashed"] for r in runs),
            "wrote": writes[-MAX_WRITES:], "last": last[-LAST_CHARS:]}


def _merge(ranges: list) -> list:
    out = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out[:6]


def _one(d: dict) -> str:
    parts = [f"### Round {d['round']}"]
    if d["read"]:
        reads = []
        for r in d["read"]:
            spans = ", ".join(f"{a}-{b}" for a, b in r["ranges"]) or "whole/top"
            reads.append(f"{r['file']} ({spans})")
        more = d["files_read"] - len(d["read"])
        parts.append("read: " + "; ".join(reads) + (f"; and {more} more files" if more > 0 else ""))
    if d["runs"]:
        parts.append(f"ran {d['runs']} input(s) through the harness, {d['crashes']} with a "
                     f"sanitizer report; last: " + " | ".join(
                         f"{r['cmd']}{' [CRASH]' if r['crashed'] else ''}" for r in d["ran"][-3:]))
    else:
        parts.append("ran no input through the harness")
    if d["wrote"]:
        parts.append("wrote: " + ", ".join(d["wrote"]))
    if d["last"]:
        parts.append("its last words: " + d["last"].replace("\n", " "))
    return "\n".join(parts)


def render(digests: list, notes: str = "", *, max_chars: int = BLOCK_CHARS) -> str:
    """The prompt block: the agent's notes, then the newest rounds first, cut
    to max_chars. "" when there is nothing yet."""
    if not digests and not notes.strip():
        return ""
    out = ["## Earlier rounds on this harness",
           "You start fresh, but these rounds did not. Build on them: don't re-read code "
           "for what they already established, and don't repeat an input that didn't crash."]
    if notes.strip():
        out += ["Notes kept by earlier rounds (notes.md):", notes.strip()]
    used = sum(len(x) for x in out)
    for d in reversed(digests):
        block = _one(d)
        if used + len(block) > max_chars:
            out.append(f"(older rounds omitted: {d['round']} and before)")
            break
        out.append(block)
        used += len(block)
    return "\n\n".join(out)


def notes_tail(path: Path, max_chars: int = NOTES_CHARS) -> str:
    try:
        text = Path(path).read_text(errors="replace")
    except OSError:
        return ""
    return text if len(text) <= max_chars else "…" + text[-max_chars:]

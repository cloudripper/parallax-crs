"""PreToolUse hook: an agent never writes a submission directory.

The primary control is structural (agents write candidates under /work;
only our code promotes). This is the backstop. It asks the same question
cc-fuzzer's own hook asks (`gate.classify_finding_write` with our
protected_dirs), and adds what that check leaves open:

  * Write / Edit / MultiEdit / NotebookEdit: any target under a protected
    dir is denied (resolved, so `..` and symlinks do not get around it);
  * Bash: denied when the core gate denies, and also when the command
    names a protected dir together with anything that can write (a
    redirection, cp/mv/tee/dd/install/ln/rsync/touch, python/perl/sh -c).

A hook that cannot read its input allows (the structural control still
holds); a hook that cannot reach a verdict on a command that names a
protected dir denies.

Harness scope (CRC_HARNESS_SCOPE: `designated` (default) or `any`; any other
value keeps the scope): a challenge has one designated harness
(CRC_HARNESS), and a CPV must be found through it. Bash
commands that run another harness binary from the build outputs, or pass
`--harness` naming another one (crs-fuzz, libCRS run-pov, crc-* tools), are
denied. `any` turns the check off.

It also handles one malformed call: Read with a `pages` argument on a file
that is not a PDF (GLM models send it, even `pages: "false"`; the CLI then
rejects the call or reads from the top, and the model repeats the same call
until its round's budget is gone). With an `offset` the argument is dropped
through the documented `updatedInput`. Without one the model has put the
line it wanted in `pages`, and dropping it would read lines 1-N again (a
shadowsocks patch round can re-read the top of json.c 15 times that way),
so the call is denied with how to ask for those lines.

Wired through `claude --settings` so no settings file lands in the source
tree (and so in no patch). Output: the documented PreToolUse JSON with
permissionDecision "deny", plus exit 2 with the reason on stderr, which
blocks the call on CLI versions that predate the JSON form.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from cc_fuzzer_crc import paths

WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
_WRITER = re.compile(
    r"(>|\b(cp|mv|tee|dd|install|ln|rsync|touch|truncate|mkdir|rm|chmod|unzip|tar|"
    r"python3?|perl|sh|bash|xxd|printf|echo|cat)\b)")


def _protected() -> list[str]:
    extra = [d for d in (os.environ.get("CRC_PROTECTED_DIRS") or "").split(":") if d]
    return sorted(set(paths.protected_dirs() + extra))


def _under(path: str, d: str) -> bool:
    try:
        p = Path(path).expanduser()
        p = (p if p.is_absolute() else Path.cwd() / p).resolve(strict=False)
        root = Path(d).resolve(strict=False)
    except (OSError, RuntimeError):
        return True
    return p == root or root in p.parents


def decide(event: dict) -> tuple[bool, str]:
    """(allowed, reason)."""
    tool = event.get("tool_name") or ""
    ti = event.get("tool_input") or {}
    dirs = _protected()
    if tool in WRITE_TOOLS:
        target = ti.get("file_path") or ti.get("notebook_path") or ti.get("path") or ""
        for d in dirs:
            if target and _under(target, d):
                return False, (f"{target} is under {d}, a submission directory. Only the "
                               f"promoter writes there: put a PoV candidate in "
                               f"{paths.POV_CANDIDATES} (it is triaged automatically, or run "
                               f"`crc-promote-pov <file>`), a patch candidate in "
                               f"{paths.PATCH_CANDIDATES}.")
        return True, ""
    if tool == "Read":
        if _misplaced_pages(ti):
            return False, (f"Read: `pages` only applies to PDFs and was ignored, so this "
                           f"would read from line 1. To read lines N to N+L of a source "
                           f"file pass offset=N and limit=L and no `pages` (or run "
                           f"`sed -n 'N,Mp' {ti.get('file_path') or '<file>'}`).")
        return True, ""
    if tool != "Bash":
        return True, ""
    cmd = ti.get("command") or ""
    ok, why = harness_scope(cmd)
    if not ok:
        return False, why
    named = [d for d in dirs if d.rstrip("/") in cmd]
    if not named:
        return True, ""
    try:
        from cc_fuzzer_core import gate
        v = gate.classify_finding_write(cmd, tool="Bash", path="",
                                        config={"gate": {"protected_dirs": dirs,
                                                         "allow_commands": []}})
        if not v.allowed:
            return False, v.reason
    except Exception as e:  # noqa: BLE001 - no verdict on a command naming a protected dir
        return False, f"gate could not classify a command naming {named[0]}: {e}"
    if _WRITER.search(cmd):
        return False, (f"this command names {named[0]} and can write; submission "
                       f"directories are written only by the promoter. Reading them is "
                       f"fine with `ls`.")
    return True, ""


_NOT_HARNESS = re.compile(r"(\.(so[.0-9]*|a|zip|options|dict|sh|py|txt|json|log|tar|gz)$)|"
                          r"^(llvm-symbolizer|jazzer.*|afl-.*|honggfuzz|centipede.*)$")
_HARNESS_FLAG = re.compile(r"--harness[= ]+['\"]?([A-Za-z0-9_.+-]+)")


def _harness_dirs() -> list[Path]:
    return [paths.OUT, paths.DEBUG_BUILD, Path("/work/coverage-build"), Path("/out/coverage")]


def _other_harnesses(designated: str) -> set[str]:
    """Executables in the build outputs that look like fuzz harnesses."""
    out = set()
    for d in _harness_dirs():
        try:
            for f in d.iterdir():
                if (f.name != designated and f.is_file() and os.access(f, os.X_OK)
                        and not _NOT_HARNESS.search(f.name)):
                    out.add(f.name)
        except OSError:
            continue
    return out


def scope_open() -> bool:
    """CRC_HARNESS_SCOPE is `designated` (default) or `any`. Anything else is
    a typo and keeps the gate closed."""
    v = (os.environ.get("CRC_HARNESS_SCOPE") or "designated").strip().lower()
    if v not in ("designated", "any"):
        print(f"crc-gate-hook: CRC_HARNESS_SCOPE={v!r} is not designated|any; "
              "keeping the harness scope", file=sys.stderr)
        return False
    return v == "any"


def harness_scope(cmd: str) -> tuple[bool, str]:
    """(allowed, reason) for a Bash command under the harness scope."""
    designated = os.environ.get("CRC_HARNESS") or ""
    if scope_open() or not designated:
        return True, ""
    why = (f"this challenge has one designated harness, `{designated}`; a PoV must "
           f"crash through it, so work with that harness only")
    for m in _HARNESS_FLAG.finditer(cmd):
        if m.group(1) != designated:
            return False, f"`--harness {m.group(1)}`: {why}."
    others = _other_harnesses(designated)
    for seg in re.split(r"[;|&()\n]+|\$\(|`", cmd):
        words = [w.strip("'\"") for w in seg.split()]
        for i, w in enumerate(words):
            # a path to it (/out/x, ./x) anywhere, or its bare name run as a command
            if w.rsplit("/", 1)[-1] in others and ("/" in w or i == 0):
                return False, f"`{w}` is another harness: {why}."
    return True, ""


def _pages_on_non_pdf(ti: dict) -> bool:
    return "pages" in ti and not str(ti.get("file_path") or "").lower().endswith(".pdf")


def _misplaced_pages(ti: dict) -> bool:
    """`pages` on a non-PDF and no offset: the model meant a line number."""
    return _pages_on_non_pdf(ti) and ti.get("offset") in (None, "")


def repaired_input(event: dict) -> dict | None:
    """The tool input with a non-PDF Read's `pages` dropped, or None."""
    if event.get("tool_name") != "Read":
        return None
    ti = event.get("tool_input") or {}
    if not _pages_on_non_pdf(ti):
        return None
    return {k: v for k, v in ti.items() if k != "pages"}


def main() -> int:
    raw = sys.stdin.read()
    try:
        event = json.loads(raw) if raw.strip() else {}
    except ValueError:
        return 0
    allowed, reason = decide(event)
    if allowed:
        fixed = repaired_input(event)
        if fixed is not None:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                     "permissionDecision": "allow",
                                                     "updatedInput": fixed}}))
        return 0
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": "deny",
                                             "permissionDecisionReason": reason}}))
    print(reason, file=sys.stderr)
    return 2


DEDUP_HOOK = "crc-dedup-hook"
GOVERNOR_HOOK = "crc-governor-hook"


ORCHESTRATE_GATE, WORKER_BRIEF, WORKER_STOP = "crc-orchestrate-gate", "crc-worker-brief", "crc-worker-stop"
ESCALATE_HOOK = "crc-escalate"
ORCHESTRATE_STOP = "crc-orchestrate-stop"


def settings(hook_command: str = "crc-gate-hook", stop_commands=(),
             dedup_command: str | None = DEDUP_HOOK, governor: bool = False,
             orchestrate: bool = False) -> dict:
    """The `--settings` document that installs this hook, the duplicate-call
    hook pair (hosthooks.dedup_main) and any Stop hooks (the delta sweep gate)."""
    doc = {"hooks": {"PreToolUse": [
        {"matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit|Read",
         "hooks": [{"type": "command", "command": hook_command, "timeout": 20}]}]}}
    if dedup_command:
        dedup = {"type": "command", "command": dedup_command, "timeout": 10}
        doc["hooks"]["PreToolUse"].append({"matcher": "Read|Bash", "hooks": [dedup]})
        doc["hooks"]["PostToolBatch"] = [{"hooks": [dedup]}]
    if governor:
        gov = {"type": "command", "command": GOVERNOR_HOOK, "timeout": 10}
        doc["hooks"].setdefault("PostToolBatch", [{"hooks": []}])[0]["hooks"].append(gov)
    if orchestrate:
        # the top-level thread dispatches; work runs in subagents (hosthooks)
        doc["hooks"]["PreToolUse"].insert(0, {"matcher": "*", "hooks": [
            # long enough for the dispatch facts (crs-frontier); the gate
            # itself answers in milliseconds for every other tool call
            {"type": "command", "command": ORCHESTRATE_GATE, "timeout": 200}]})
        doc["hooks"]["SubagentStart"] = [{"hooks": [
            {"type": "command", "command": WORKER_BRIEF, "timeout": 10}]}]
        doc["hooks"]["SubagentStop"] = [{"hooks": [
            {"type": "command", "command": WORKER_STOP, "timeout": 10}]}]
        doc["hooks"]["PostToolUse"] = [{"matcher": "Agent|Task", "hooks": [
            {"type": "command", "command": ESCALATE_HOOK, "timeout": 10}]}]
    stops = list(stop_commands) + ([ORCHESTRATE_STOP] if orchestrate else [])
    if stops:
        doc["hooks"]["Stop"] = [{"hooks": [{"type": "command", "command": c, "timeout": 20}
                                           for c in stops]}]
    return doc


def write_settings(path: Path, hook_command: str = "crc-gate-hook", stop_commands=(),
                   governor: bool = False, orchestrate: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(settings(hook_command, stop_commands, governor=governor,
                                        orchestrate=orchestrate), indent=2))
    return path


if __name__ == "__main__":
    raise SystemExit(main())

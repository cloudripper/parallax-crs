"""Facts for the model, computed without one.

Most of an agent's tool calls (88-89% on typical targets) go to manual tracing:
which harness reaches this function, by what path, has the fuzzer got there
yet, what does it copy or allocate. All of that is deterministic. For each
target (delta: the sweep's open items in code; full scan: the cull cards in
play) a background worker asks, once per function:

    path    crs-trace path --to F, from this harness's entry
    sinks   crs-trace sinks --in F (memory-sink calls inside F)

and every round reads the latest coverage snapshot for "has the fuzzer
executed F yet". Results are cached in <work>/boot-facts.json; the round
prompt shows what is ready. The facts are leads: a missing path can be
dispatch the call graph does not see.

    CRC_BOOT_FACTS=0          off
    CRC_BOOT_FACTS_MAX        targets with facts (default 10)
    CRC_BOOT_FACTS_WAIT_S     how long round 1 waits for the first three (180; a container check takes ~150 s)
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

MAX_TARGETS = int(os.environ.get("CRC_BOOT_FACTS_MAX", "10"))
FIRST_WAIT_S = float(os.environ.get("CRC_BOOT_FACTS_WAIT_S", "180"))
QUESTION_TIMEOUT_S = 300
THREADS = 2            # the fuzzer has the other cores
SCHEMA = "boot-facts/v1"


def enabled() -> bool:
    return os.environ.get("CRC_BOOT_FACTS", "1") != "0"


@dataclass(frozen=True)
class Target:
    function: str
    file: str = ""
    line: int = 0
    why: str = ""          # "sweep h12: bounds-change" / "cull card 3: write"


CODE_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".inc", ".inl", ".ipp"}
_FUNC_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def function_name(context: str | None, file: str = "") -> str:
    """The function a sweep item is in. The sweep keeps the diff hunk's context
    line: a signature ("apprentice_sort(const void *a, const void *b)",
    "static int foo(") or, outside code, prose. "" when there is none."""
    if not context or (file and Path(file).suffix.lower() not in CODE_EXT):
        return ""
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", context.strip()):
        return context.strip()                     # already a bare name
    m = _FUNC_RE.search(context)
    return m.group(1) if m else ""


def from_sweep(doc: dict, limit: int = MAX_TARGETS) -> list:
    """Open sweep items in code, in the sweep's own order, one per function."""
    done = set((doc.get("verdicts") or {}).keys())
    out, seen = [], set()
    for it in doc.get("items") or []:
        fn = function_name(it.get("function"), it.get("file") or "")
        if not fn or fn in seen:
            continue
        sinks = [s for s in it.get("sinks") or [] if s.get("id") not in done]
        if not sinks:
            continue
        classes = sorted({c for s in sinks for c in (s.get("classes") or [s.get("class")]) if c})
        seen.add(fn)
        out.append(Target(fn, it.get("file") or "", int((it.get("lines") or [0])[0] or 0),
                          f"sweep {it.get('id')}: {', '.join(classes) or 'change'}"))
        if len(out) >= limit:
            break
    return out


def from_cards(batch: list, limit: int = MAX_TARGETS) -> list:
    out, seen = [], set()
    for i, c in enumerate(batch or [], 1):
        fn = c.get("function")
        if not fn or fn in seen:
            continue
        seen.add(fn)
        out.append(Target(fn, c.get("path") or "", int(c.get("line") or 0),
                          f"cull card {i}: {c.get('family') or c.get('pattern') or 'candidate'}"))
        if len(out) >= limit:
            break
    return out


def executed(coverage_json: Path | None) -> tuple:
    """({function names executed by the corpus}, snapshot time) from the latest
    coverage snapshot; (None, None) without one. Static functions appear as
    'file.c:name': both spellings go in."""
    if not coverage_json or not Path(coverage_json).is_file():
        return None, None
    try:
        d = json.loads(Path(coverage_json).read_text())
    except (OSError, ValueError):
        return None, None
    names = set()
    for e in d.get("executed") or []:
        n = e.get("name") if isinstance(e, dict) else str(e)
        if n:
            names.add(n)
            names.add(n.rsplit(":", 1)[-1])
    return names, d.get("ts")


class Facts:
    """The cache and its worker."""

    def __init__(self, work_dir: Path, harness: str, *, ask=None):
        self.path = Path(work_dir) / "boot-facts.json"
        self.harness = harness
        self._ask = ask or self._crs_trace
        self._lock = threading.Lock()
        self.data = self._load()
        self.targets: list = []

    # -- cache
    def _load(self) -> dict:
        try:
            d = json.loads(self.path.read_text())
            if d.get("schema") == SCHEMA:
                return d
        except (OSError, ValueError):
            pass
        return {"schema": SCHEMA, "functions": {}}

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1, sort_keys=True))
        tmp.replace(self.path)

    def ready(self, fn: str) -> bool:
        return fn in self.data["functions"]

    # -- questions
    def _crs_trace(self, kind: str, fn: str) -> str:
        from crs.tools import trace
        ql, ext = trace.query(kind, target=fn, harness=self.harness)
        rows = trace.evaluate(ql, ext, threads=THREADS, timeout=QUESTION_TIMEOUT_S)
        if kind == "path":
            return trace.render("path", rows, target=fn)
        return trace.render("sinks", rows, target=fn, limit=8)

    def compute(self, targets: list, *, stop: threading.Event | None = None) -> int:
        """Ask the questions for targets not cached yet; returns how many."""
        n = 0
        for t in targets:
            if stop is not None and stop.is_set():
                break
            if self.ready(t.function):
                continue
            entry = {"file": t.file, "line": t.line, "asked": time.strftime("%H:%M:%S")}
            for kind in ("path", "sinks"):
                t0 = time.monotonic()
                try:
                    entry[kind] = self._ask(kind, t.function)
                except Exception as e:  # noqa: BLE001 - one bad question never stops the rest
                    entry[kind] = f"unavailable ({type(e).__name__}: {str(e)[:120]})"
                entry[f"{kind}_s"] = round(time.monotonic() - t0, 1)
            with self._lock:
                self.data["functions"][t.function] = entry
                self._save()
            n += 1
        return n

    def note_reach(self, coverage_json: Path | None) -> None:
        """Record from a coverage snapshot whether the fuzzer executes each
        function with facts ("reached": true/false, "coverage_at"), so the
        file alone answers it (code-tracer reads it; the state dirs are off
        limits to the agent)."""
        ex, ts = executed(coverage_json)
        if ex is None:
            return
        with self._lock:
            for fn, e in self.data["functions"].items():
                e["reached"] = fn in ex
                e["coverage_at"] = ts
            self._save()

    # -- the round prompt
    def render(self, targets: list, coverage_json: Path | None = None,
               chains: dict | None = None) -> str:
        """`chains`: function -> a call chain from the harness that cull found
        (its candidates' call_chain); it replaces a "no call path" answer."""
        ex, ts = executed(coverage_json)
        chains = chains or {}
        when = time.strftime("%H:%M", time.gmtime(ts)) + " UTC" if isinstance(ts, (int, float)) else ""
        lines = []
        for t in targets:
            f = self.data["functions"].get(t.function)
            if f is None:
                continue
            if ex is None:
                reach = "fuzzer coverage not measured yet"
            elif t.function in ex:
                reach = "the fuzzer **already executes it**"
            else:
                reach = f"the fuzzer has **not reached it**{f' (coverage at {when})' if when else ''}"
            where = f"{t.file}:{t.line}" if t.file else ""
            lines.append(f"- `{t.function}` ({where}; {t.why}): {reach}.")
            for kind in ("path", "sinks"):
                text = (f.get(kind) or "").strip()
                if kind == "path" and text.startswith(NO_PATH):
                    text = _no_path(text, chains.get(t.function), reached=ex is not None and t.function in ex)
                if text:
                    lines += ["    " + ln for ln in text.splitlines()[:10]]
        if not lines:
            return ""
        return "\n".join([
            "Facts computed for you without a model (call graph from CodeQL, reach from the "
            "fuzzer's coverage). Use them instead of tracing by hand; check one before you "
            "build on it: a missing path can be dispatch the call graph does not see."] + lines)


# crs-trace's answer when its call graph has no path (crs/tools/trace.py)
NO_PATH = "No call path from"


def _no_path(text: str, chain: list | None, *, reached: bool) -> str:
    """A "no call path" answer next to evidence that there is one: cull's
    call chain, or the fuzzer executing the function. The CodeQL call graph
    misses dispatch through function pointers and method tables (libssh2's
    kex method table, for one), and a bare "No call path" would lead the model
    to rule out a reachable function."""
    if chain:
        return ("Call path (from cull; the CodeQL call graph misses this dispatch): "
                + " → ".join(chain))
    if reached:
        return ("The CodeQL call graph has no path to it, but the fuzzer executes it: it is "
                "reached through dispatch the graph misses (a function pointer or a method "
                "table), so do not treat it as unreachable.")
    return text


def start_worker(facts: Facts, targets_fn, stop: threading.Event, *, every_s: float = 60) -> threading.Thread:
    """Background: keep computing facts for whatever targets_fn() returns."""
    def loop():
        while not stop.is_set():
            try:
                ts = targets_fn() or []
                facts.targets = ts
                if facts.compute(ts, stop=stop):
                    logger.info("boot facts: %d of %d target(s) ready (%s)",
                                sum(facts.ready(t.function) for t in ts), len(ts), facts.path)
            except Exception:  # noqa: BLE001 - facts are a bonus
                logger.exception("boot facts failed")
            stop.wait(every_s)
    th = threading.Thread(target=loop, name="boot-facts", daemon=True)
    th.start()
    return th


def wait_first(facts: Facts, stop: threading.Event, *, n: int = 3, timeout_s: float = FIRST_WAIT_S) -> bool:
    """Round 1 waits (bounded) until the first n targets have facts."""
    t0 = time.monotonic()
    end = t0 + timeout_s
    while time.monotonic() < end and not stop.is_set():
        ts = facts.targets[:n]
        if not ts and time.monotonic() - t0 > 20:
            return False                    # nothing to compute facts for
        if ts and all(facts.ready(t.function) for t in ts):
            return True
        stop.wait(2)
    return False

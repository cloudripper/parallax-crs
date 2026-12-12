"""crs-frontier: where the current corpus stops on the way to a source line.

From the coverage build's own counts (`llvm-cov export`), deterministically:

    sink-runs          the line runs (N times): the corpus reaches it; what is
                       missing is in the data, not the path
    function-not-run   the function holding the line never ran
    blocked            the line's function runs, the line does not; the
                       corpus stops at the branch at file:line, evaluated N
                       times and never taken toward the line (or, with no
                       such branch, at the last code that ran before it)

Why it matters: on a libssh2 use-after-free, the branch right before the
dangling free was evaluated 38 times and never taken. Workers who do not see
that fact settle the card negative from conditions they have not tested.

    crs-frontier <file:line> [<file:line> ...] [--reaching N] [--json]

`--reaching N` lists up to N corpus inputs that run the frontier line (the
debug build under gdb), the inputs to start from.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

CODE, EXPANSION, BRANCH = 0, 1, 4    # llvm-cov region kinds
# A statement that is one macro call (a free through LIBSSH2_FREE) has only an
# expansion region at its site; its count is the site's.
RAN_KINDS = (CODE, EXPANSION)


def _same_file(name: str, path: str) -> bool:
    a, b = name.replace("\\", "/"), path.replace("\\", "/").lstrip("./")
    return a == b or a.endswith("/" + b)


def _span(r) -> tuple:
    return (r[2] - r[0], r[3] - r[1])


def _contains(r, line: int) -> bool:
    return r[0] <= line <= r[2]


def frontier(data: dict, path: str, line: int) -> dict:
    """The frontier fact for `path:line` from one `llvm-cov export` data
    object (data["data"][0]). Pure; never raises on odd input."""
    best = None
    for fn in data.get("functions") or []:
        files = fn.get("filenames") or []
        if not files or not _same_file(files[0], path):
            continue
        code = [r for r in fn.get("regions") or [] if len(r) >= 8 and r[5] == 0 and r[7] in RAN_KINDS]
        if not code:
            continue
        outer = min(code, key=lambda r: (r[0], r[1]))
        last = max(code, key=lambda r: (r[2], r[3]))
        if not (outer[0] <= line <= last[2]):
            continue
        span = last[2] - outer[0]
        if best is None or span < best[0]:
            best = (span, fn, code)
    if best is None:
        return {"target": f"{path}:{line}", "state": "unknown"}
    _, fn, code = best
    name = fn.get("name", "")
    out = {"target": f"{path}:{line}", "function": name, "function_count": fn.get("count", 0)}
    if not fn.get("count"):
        return dict(out, state="function-not-run")
    holding = sorted((r for r in code if _contains(r, line)), key=_span)
    if not holding:
        return dict(out, state="unknown")
    if holding[0][4] > 0:
        return dict(out, state="sink-runs", count=holding[0][4])
    ran = next((r for r in holding if r[4] > 0), None)
    zero = [r for r in holding if r[4] == 0 and (ran is None or _span(r) < _span(ran))]
    z = max(zero, key=_span)                  # the outermost unexecuted region around the line
    lo = ran[0] if ran else 0
    branches = [b for b in fn.get("branches") or []
                if len(b) >= 6 and (len(b) < 7 or b[6] == 0) and lo <= b[0]
                and (b[0], b[1]) <= (z[0], z[1]) and b[4] + b[5] > 0 and (b[4] == 0 or b[5] == 0)]
    out.update(state="blocked", unrun_from=z[0], enclosing_count=ran[4] if ran else 0)
    if branches:
        b = max(branches, key=lambda b: (b[0], b[1]))
        out["branch"] = {"line": b[0], "evaluated": b[4] + b[5],
                         "never": "true" if b[4] == 0 else "false"}
    else:
        before = [r for r in code if r[4] > 0 and (r[2], r[3]) <= (z[0], z[1]) and r[0] >= lo]
        if before:
            out["last_run_line"] = max(r[2] for r in before)
    return out


def render(f: dict) -> str:
    """One line for a prompt or a card."""
    t, st = f["target"], f.get("state")
    if st == "sink-runs":
        return f"{t}: the corpus runs this line ({f['count']}x); what is missing is in the data."
    if st == "function-not-run":
        return f"{t}: its function {f.get('function')} never runs in the corpus."
    if st == "blocked":
        b = f.get("branch")
        if b:
            return (f"{t}: the corpus stops at the branch at line {b['line']} - evaluated "
                    f"{b['evaluated']}x, never {b['never']}; the code toward the line, from "
                    f"line {f['unrun_from']}, never runs.")
        return (f"{t}: the corpus runs its function but not the code from line "
                f"{f['unrun_from']}; the last code that runs ends at line "
                f"{f.get('last_run_line', '?')}.")
    return f"{t}: no coverage for this line."


def _callsites(fn: str, timeout: int = 120) -> list[tuple]:
    """[(caller, file, line)] for every call or reference to `fn` (crs-trace
    callsites; the CodeQL database). Empty when there is none or it fails.
    Cached per function for the run (the code does not change)."""
    import tempfile
    from crs.tools import trace
    name = fn.split(":")[-1]                   # coverage names statics file.c:fn
    cache = Path(tempfile.gettempdir()) / f"crs-callsites-{name}.json"
    try:
        return [tuple(r) for r in json.loads(cache.read_text())]
    except (OSError, ValueError):
        pass
    try:
        ql, ext = trace.query("callsites", target=name)
        rows = trace.evaluate(ql, ext)
    except Exception:  # noqa: BLE001 - the climb is advisory
        return []
    out = []
    for r in rows or []:
        try:
            out.append((r[0], r[1], int(r[2])))
        except (IndexError, ValueError, TypeError):
            continue
    out = sorted(set(out), key=lambda r: (r[1], r[2]))
    try:
        cache.write_text(json.dumps(out))
    except OSError:
        pass
    return out


def climb(data: dict, fn: str, *, depth: int = 2, callsites=_callsites, limit: int = 4,
          _seen=None) -> list[dict]:
    """For a function the corpus never runs: the frontier at each place it is
    called from, climbing (up to `depth`) past callers that never run either.
    Call sites in callers that run come first."""
    seen = _seen if _seen is not None else set()
    out = []
    for caller, path, line in callsites(fn):
        if (path, line) in seen:
            continue
        seen.add((path, line))
        f = frontier(data, path, line)
        f["via"] = {"caller": caller, "calls": fn.split(":")[-1]}
        if f.get("state") == "function-not-run" and depth > 1:
            f["above"] = climb(data, f.get("function") or caller, depth=depth - 1,
                               callsites=callsites, limit=2, _seen=seen)
        out.append(f)
    rank = {"blocked": 0, "sink-runs": 1, "function-not-run": 2, "unknown": 3}
    return sorted(out, key=lambda f: rank.get(f.get("state"), 4))[:limit]


def render_climb(facts: list, indent: str = "    ") -> list[str]:
    lines = []
    for f in facts:
        v = f.get("via", {})
        head = f"{indent}called from {v.get('caller')} at {f['target']}: "
        if f.get("state") == "sink-runs":
            lines.append(head + f"that call site runs ({f['count']}x), yet {v.get('calls')} "
                         "never does: it is a dispatch the corpus resolves elsewhere.")
        else:
            lines.append(head + render(f).split(": ", 1)[-1])
        lines += render_climb(f.get("above") or [], indent + "    ")
    return lines


import re as _re

_FREE = _re.compile(r"\b(\w*(?:free|FREE)\w*)\s*\(([^;]*)\)")
_NULLED = _re.compile(r"^\s*([A-Za-z_][\w.\->\[\]]*)\s*=\s*NULL\s*;")


def dangled(diff_text: str) -> list[dict]:
    """Pointers a delta leaves dangling: each `X = NULL;` the diff removes
    right after a free of X. [{file, free_line (in the changed code), place}]."""
    out, cur, new_ln, recent = [], None, 0, []
    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            cur = raw[6:] if raw.startswith("+++ b/") else raw[4:]
            continue
        m = _re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)", raw)
        if m:
            new_ln, recent = int(m.group(1)), []
            continue
        if cur is None or raw.startswith("--- ") or raw.startswith("\\"):
            continue
        if raw.startswith("-"):
            n = _NULLED.match(raw[1:])
            if n:
                member = _re.split(r"->|\.", n.group(1))[-1]
                for ln, text in reversed(recent[-4:]):
                    f = _FREE.search(text)
                    if f and _re.search(r"\b" + _re.escape(member) + r"\b", f.group(2)):
                        out.append({"file": cur, "free_line": ln, "place": n.group(1)})
                        break
            continue
        text = raw[1:] if raw[:1] in ("+", " ") else raw
        recent.append((new_ln, text))
        new_ln += 1
    return out


def field_sites(root: Path, place: str, *, skip=(), limit: int = 400) -> dict:
    """{store, read, free: [file:line]} for the field `place` ends in, over
    the C sources under `root`."""
    member = _re.split(r"->|\.", place)[-1]
    pat = _re.compile(r"(?:->|\.)" + _re.escape(member) + r"\b")
    addr = _re.compile(r"&\s*\(?\s*[\w.\->\[\]]*(?:->|\.)" + _re.escape(member) + r"\b")
    store = _re.compile(r"(?:->|\.)" + _re.escape(member) + r"\s*=[^=]")
    sites = {"store": [], "read": [], "free": []}
    n = 0
    for p in sorted(Path(root).rglob("*.c")):
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        rel = str(p.relative_to(root))
        for i, line in enumerate(text.splitlines(), 1):
            if not pat.search(line) or (rel, i) in skip:
                continue
            f = _FREE.search(line)
            if addr.search(line):
                kind = "store"
            elif f and pat.search(f.group(2)):
                kind = "free"
            elif store.search(line):
                if _re.search(r"=\s*NULL\s*;", line):
                    continue
                kind = "store"
            else:
                kind = "read"
            sites[kind].append(f"{rel}:{i}")
            n += 1
            if n >= limit:
                return sites
    return sites


def lifetime_facts(diff_text: str, root: Path, targets: list[tuple], *, near: int = 40) -> list[str]:
    """For targets near a pointer the delta leaves dangling (or at one of its
    sites): what a crash on it needs, as lines for a prompt."""
    out = []
    for d in dangled(diff_text):
        skip = {(d["file"], d["free_line"])}
        sites = field_sites(root, d["place"], skip=skip)
        allsites = {s for v in sites.values() for s in v}
        hit = any((_same_file(d["file"], p) or _same_file(p, d["file"])) and abs(ln - d["free_line"]) <= near
                  or any(_same_file(s.rsplit(":", 1)[0], p) and s.endswith(f":{ln}") for s in allsites)
                  for p, ln in targets)
        if not hit:
            continue

        def few(xs, k=8):
            return ", ".join(xs[:k]) + (f" (+{len(xs) - k} more)" if len(xs) > k else "") if xs else "none"
        out.append(f"Lifetime (from the delta): the diff removed `{d['place']} = NULL` right after "
                   f"the free at {d['file']}:{d['free_line']}, so {d['place']} is left pointing at "
                   f"freed memory. A crash needs, in one run: the field set (stores: "
                   f"{few(sites['store'])}), then that free, then a later use of the stale "
                   f"pointer (reads: {few(sites['read'])}; frees: {few(sites['free'])}). "
                   f"Reaching the free alone does not crash; check each stage with crs-frontier.")
    return out


EXPORT_CACHE_S = float(os.environ.get("CRC_FRONTIER_CACHE_S", "180"))


def export_data(harness: str, corpus: Path, *, build_dir=None, timeout: int = 600):
    """(data, coverage-build harness) from replaying `corpus`, or None. A
    replay younger than CRC_FRONTIER_CACHE_S is reused: the orchestrator
    dispatches several workers at once, each with its facts."""
    import tempfile
    cache = Path(tempfile.gettempdir()) / f"crs-frontier-{harness}.json"
    try:
        if EXPORT_CACHE_S > 0 and time.time() - cache.stat().st_mtime < EXPORT_CACHE_S:
            doc = json.loads(cache.read_text())
            return doc["data"], Path(doc["hb"])
    except (OSError, ValueError, KeyError):
        pass
    got = _export_fresh(harness, corpus, build_dir=build_dir, timeout=timeout)
    if got is not None and EXPORT_CACHE_S > 0:
        try:
            tmp = cache.with_suffix(".tmp")
            tmp.write_text(json.dumps({"data": got[0], "hb": str(got[1])}))
            os.replace(tmp, cache)
        except OSError:
            pass
    return got


def _export_fresh(harness: str, corpus: Path, *, build_dir=None, timeout: int = 600):
    """(data, coverage-build harness) from replaying `corpus`, or None."""
    from crs.tools import coverage
    from crs.tools.common import require_harness, resolve_build_dir
    import tempfile
    try:
        bd = resolve_build_dir("coverage", build_dir)
        hb = require_harness(bd, harness)
        with tempfile.TemporaryDirectory(prefix="crs-frontier-") as tmp:
            got = coverage.replay_profile(hb, corpus, Path(tmp), harness, timeout=timeout)
            if got is None:
                return None
            profdata, cov_tool, _ = got
            r = subprocess.run([cov_tool, "export", str(hb), f"-instr-profile={profdata}",
                                "-skip-expansions"], capture_output=True, text=True,
                               timeout=timeout)
            return json.loads(r.stdout or "{}")["data"][0], hb
    except (SystemExit, OSError, ValueError, KeyError, IndexError, subprocess.TimeoutExpired):
        return None


def hits_by_input(output: str) -> list[str]:
    """Inputs during which the breakpoint fired, from one gdb run of the
    fuzzer over many inputs: libFuzzer prints `Running: <file>` before each
    input and the breakpoint's commands print FRONTIER-HIT (stdout and
    stderr merged, in order)."""
    cur, found = None, []
    for ln in output.splitlines():
        if ln.startswith("Running: "):
            cur = ln[len("Running: "):].strip()
        elif "FRONTIER-HIT" in ln and cur and cur not in found:
            found.append(cur)
    return found


def reaching(harness: str, corpus: Path, path: str, line: int, *, limit: int = 5,
             scan: int = 400, timeout: int = 90) -> list[str]:
    """Up to `limit` corpus inputs that run `path:line`: one gdb run of the
    debug build over up to `scan` inputs, a breakpoint that prints and
    continues (one gdb per input takes ~1 s each, too slow at dispatch)."""
    from crs.tools.common import harness_cwd, require_harness, resolve_build_dir
    try:
        hb = require_harness(resolve_build_dir("debug", None), harness)
    except SystemExit:
        return []
    files = [str(p) for p in sorted(Path(corpus).iterdir()) if p.is_file()][:scan]
    if not files:
        return []
    import tempfile
    script = tempfile.NamedTemporaryFile("w", suffix=".gdb", delete=False)
    # libFuzzer's per-input timeout is a SIGALRM: gdb must pass it, or a slow
    # input stops the whole run
    script.write("set pagination off\nset confirm off\nset breakpoint pending on\n"
                 "handle SIGALRM nostop noprint pass\nhandle SIGPIPE nostop noprint pass\n"
                 f"break {os.path.basename(path)}:{line}\n"
                 "commands\nsilent\nprintf \"FRONTIER-HIT\\n\"\ncontinue\nend\nrun\nquit\n")
    script.close()
    cmd = ["gdb", "-q", "-batch", "-x", script.name, "--args", str(hb), "-runs=1", "-timeout=5", *files]
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=0")
    found, rest, t_end = [], files, time.monotonic() + timeout
    try:
        # a crashing or timed-out input ends libFuzzer's run: go on after it
        while rest and len(found) < limit and time.monotonic() < t_end:
            try:
                r = subprocess.run(cmd[:cmd.index("-timeout=5") + 1] + rest, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, env=env, cwd=harness_cwd(hb),
                                   timeout=max(1.0, t_end - time.monotonic()))
                out = r.stdout
            except subprocess.TimeoutExpired as e:
                out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            found += [f for f in hits_by_input(out) if f not in found]
            ran = [ln[len("Running: "):].strip() for ln in out.splitlines() if ln.startswith("Running: ")]
            if not ran or ran[-1] not in rest:
                break
            rest = rest[rest.index(ran[-1]) + 1:]
    except OSError:
        return found[:limit]
    finally:
        os.unlink(script.name)
    return found[:limit]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="crs-frontier", description=__doc__.split("\n\n")[0])
    ap.add_argument("targets", nargs="+", help="file:line (file as in the source tree)")
    ap.add_argument("--harness", default=os.environ.get("CRC_HARNESS"))
    ap.add_argument("--corpus", type=Path)
    ap.add_argument("--reaching", type=int, default=0,
                    help="list up to N corpus inputs that run the frontier line")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--lifetime", action="store_true",
                    help="add what a crash needs for pointers the delta leaves dangling "
                         "(the diff at $CRC_DELTA_DIFF, sources at $OSS_CRS_REPO_PATH)")
    ap.add_argument("--anchor", action="store_true",
                    help="with --lifetime: when a target is in a file where the delta leaves "
                         "a pointer dangling, put that free's line first (deep-workers)")
    ap.add_argument("--max", type=int, default=0,
                    help="frontier for at most N targets (those nearest the delta first); "
                         "--lifetime still looks at all of them")
    ap.add_argument("--no-climb", action="store_true",
                    help="do not follow a never-run function up to its callers")
    a = ap.parse_args(argv)
    if not a.harness:
        print("crs-frontier: no harness (--harness or CRC_HARNESS)", file=sys.stderr)
        return 2
    from crs.tools.common import corpus_dir
    corpus = a.corpus or corpus_dir(a.harness)
    tl = []
    for t in a.targets:
        path, _, ln = t.rpartition(":")
        if not path or not ln.isdigit():
            print(f"crs-frontier: not file:line: {t}", file=sys.stderr)
            return 2
        tl.append((path, int(ln)))
    # the static, fast facts first: printed before the coverage replay, so a
    # caller with a deadline (the dispatch gate) keeps them even if it is cut
    life, diff_text = [], ""
    if a.lifetime and os.environ.get("CRC_DELTA_DIFF"):
        try:
            diff_text = Path(os.environ["CRC_DELTA_DIFF"]).read_text(errors="replace")
            root = Path(os.environ.get("OSS_CRS_REPO_PATH") or os.getcwd())
            life = lifetime_facts(diff_text, root, tl)
        except (OSError, ValueError):
            life = []
        if a.anchor and diff_text:
            # a deep-worker on a card in that file gets the free's frontier, its
            # reaching inputs and the stages, whatever lines its prompt names
            for d in dangled(diff_text):
                if any(_same_file(p, d["file"]) or _same_file(d["file"], p) for p, _ in tl):
                    path = next(p for p, _ in tl if _same_file(p, d["file"]) or _same_file(d["file"], p))
                    if (path, d["free_line"]) not in tl:
                        tl.insert(0, (path, d["free_line"]))
            try:
                life = lifetime_facts(diff_text, Path(os.environ.get("OSS_CRS_REPO_PATH") or os.getcwd()), tl)
            except (OSError, ValueError):
                pass
        if not a.json:
            for ln in life:
                print(ln, flush=True)
    if a.max and len(tl) > a.max:
        frees = [(d["file"], d["free_line"]) for d in dangled(diff_text)] if diff_text else []

        def near(t):
            ds = [abs(t[1] - fl) for f, fl in frees if _same_file(t[0], f) or _same_file(f, t[0])]
            return min(ds) if ds else 10 ** 6
        tl = sorted(tl, key=near)[:a.max]
    a.targets = [f"{p}:{ln}" for p, ln in tl]
    got = export_data(a.harness, corpus)
    if got is None:
        print("crs-frontier: no coverage (no coverage build, corpus or llvm tools)", file=sys.stderr)
        return 1
    data, _ = got
    facts, climbed = [], False
    for t in a.targets:
        path, _, ln = t.rpartition(":")
        try:
            f = frontier(data, path, int(ln))
        except ValueError:
            print(f"crs-frontier: not file:line: {t}", file=sys.stderr)
            return 2
        first = len(facts) < 2                 # the costly parts for the first targets only
        if a.reaching and first and f.get("state") in ("blocked", "sink-runs"):
            at = f.get("branch", {}).get("line") or f.get("last_run_line") or int(ln)
            f["reaching"] = reaching(a.harness, corpus, path, at, limit=a.reaching)
        if f.get("state") == "function-not-run" and not a.no_climb and not climbed:
            climbed = True
            f["callers"] = climb(data, f.get("function") or "")
            if a.reaching:
                for c in f["callers"]:
                    if c.get("state") == "blocked" and c.get("branch"):
                        p, _, _ = c["target"].rpartition(":")
                        c["reaching"] = reaching(a.harness, corpus, p, c["branch"]["line"],
                                                 limit=a.reaching)
                        break
        facts.append(f)
        if not a.json:
            print(render(f))
            for r in f.get("reaching") or []:
                print(f"    reaches it: {r}")
            for ln in render_climb(f.get("callers") or []):
                print(ln)
            for c in f.get("callers") or []:
                for r in c.get("reaching") or []:
                    print(f"        reaches {c['target']}'s frontier: {r}")
            sys.stdout.flush()
    if a.json:
        print(json.dumps({"facts": facts, "lifetime": life}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

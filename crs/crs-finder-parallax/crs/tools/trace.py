"""crs-trace: ready-made CodeQL questions about the target's call graph.

The agent's hand-written CodeQL fails often (30 of 76 `crs-codeql run` calls
in one measured sample: QL syntax, `getPath()` on File, `regexp` for
`regexpMatch`), and its questions are the same few. These are those
questions as tested queries, parameterised:

    path --to F [--from G]    how harness input reaches F: every function on a
                              shortest call path from G (default the fuzz
                              entry, LLVMFuzzerTestOneInput), layer by layer
    callers F [--depth N]     who calls F, up to N calls back (default 2)
    callees F                 what F calls
    callsites F               every call or reference to F, with its line
    sinks (--in F | --file P) memory-sink calls (copies, string functions,
                              printf family, allocation) inside F or file P

The call graph has direct calls and the two function-pointer shapes C
dispatch is built from: a function whose address is taken inside another
function, and a handler in a global initializer (a table of callbacks),
edged from every function that reads that global. Paths are bounded to
MAX_DEPTH calls.

The query texts are constant: names, depth and the harness reach them as
external predicates (`--external`), and the queries live in one pack
directory, so CodeQL compiles each question once per container. With the
names in the text, every new function would recompile the query: 80-150 s a
question on a 12-core container under a 12-way fuzzer, against 24 s for a
repeat. The database holds every harness the project builds, each with its
own LLVMFuzzerTestOneInput; `path` starts from the current harness's
(OSS_CRS_TARGET_HARNESS, by source file stem) when it can tell which.

The queries are the .ql files in trace_ql/. `crs-trace warm` compiles them
without a database. The prepare phase's cull bundle precompiles them into
CodeQL's cache (/root/.codeql), which the runner image copies, so even the
first question skips the compile (sqlite3: 190-265 s cold, 28-51 s warm).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from .codeql import _codeql_bin, _resolve_db
from .common import run

MAX_DEPTH = 14
ENTRY = "LLVMFuzzerTestOneInput"
_NAME_RE = re.compile(r"^[A-Za-z_~][A-Za-z0-9_:~<>]*$")

QL_DIR = Path(__file__).resolve().parent / "trace_ql"
KINDS = ("path", "callers", "callees", "sinks", "callsites")


def _ql(kind: str) -> str:
    return (QL_DIR / f"{kind}.ql").read_text()


class TraceError(ValueError):
    pass


def _name(s: str, what: str) -> str:
    if not s or not _NAME_RE.match(s):
        raise TraceError(f"{what} must be a function name, got {s!r}")
    return s


def query(kind: str, *, target: str = "", src: str = ENTRY, depth: int = 2,
          file: str = "", max_depth: int = MAX_DEPTH, harness: str = "") -> tuple:
    """(QL text, {external predicate: rows}) for one question. The text
    depends on the kind only; everything else is an external."""
    if kind == "path":
        return _ql("path"), {"srcName": [_name(src, "--from")], "dstName": [_name(target, "--to")],
                       "harnessStem": [harness] if harness and _NAME_RE.match(harness) else [],
                       "maxDepth": [max_depth]}
    if kind == "callers":
        return _ql("callers"), {"dstName": [_name(target, "callers")], "maxDepth": [max(1, depth)]}
    if kind == "callees":
        return _ql("callees"), {"srcName": [_name(target, "callees")]}
    if kind == "callsites":
        return _ql("callsites"), {"dstName": [_name(target, "callsites")]}
    if kind == "sinks":
        if target:
            return _ql("sinks"), {"inFunc": [_name(target, "--in")], "inFile": []}
        if file and re.match(r"^[\w./+-]+$", file):
            return _ql("sinks"), {"inFunc": [], "inFile": [file]}
        raise TraceError("sinks needs --in FUNCTION or --file PATH")
    raise TraceError(f"unknown question {kind!r}")


def _pack() -> Path:
    """The one query pack: same path and same text every call, so CodeQL's
    compilation cache hits."""
    base = Path("/work") if Path("/work").is_dir() and os.access("/work", os.W_OK) else Path(tempfile.gettempdir())
    pack = base / "crs-trace-pack"
    pack.mkdir(parents=True, exist_ok=True)
    _put(pack / "qlpack.yml", (QL_DIR / "qlpack.yml").read_text())
    return pack


def _put(path: Path, text: str) -> None:
    if path.is_file() and path.read_text() == text:
        return
    tmp = path.with_name(f".{path.name}.{os.getpid()}")
    tmp.write_text(text)
    tmp.replace(path)


def evaluate(ql: str, externals: dict | None = None, *, db_arg=None, threads: int = 0,
             timeout: int = 1800) -> list:
    """Run one query; rows as lists of strings."""
    db = _resolve_db(db_arg)
    pack = _pack()
    # CodeQL's compile cache keys on the file name (the QL module name) as well
    # as the text: the copy keeps the shipped name, so the image's cache hits
    kind = next((k for k in KINDS if _ql(k) == ql), None)
    qfile = pack / (f"{kind}.ql" if kind else f"q-{hashlib.sha256(ql.encode()).hexdigest()[:12]}.ql")
    _put(qfile, ql)
    work = Path(tempfile.mkdtemp(prefix="crs-trace-", dir=pack.parent))
    try:
        ext = []
        for pred, rows in (externals or {}).items():
            f = work / f"{pred}.csv"
            with f.open("w", newline="") as fh:
                csv.writer(fh).writerows([v] for v in rows)
            ext.append(f"--external={pred}={f}")
        bqrs = work / "r.bqrs"
        r = run([_codeql_bin(), "query", "run", f"--database={db}", f"--threads={threads}",
                 f"--output={bqrs}", *ext, "--", str(qfile)], timeout=timeout)
        if r.returncode != 0:
            raise TraceError(f"query failed: {(r.stderr or '').strip()[-600:]}")
        dec = run([_codeql_bin(), "bqrs", "decode", "--format=csv", "--no-titles", str(bqrs)],
                  timeout=600)
        return [row for row in csv.reader(io.StringIO(dec.stdout or "")) if row]
    finally:
        shutil.rmtree(work, ignore_errors=True)


def render(kind: str, rows: list, *, target: str = "", src: str = ENTRY, limit: int = 40) -> str:
    if kind != "callsites":
        rows = sorted(rows, key=lambda r: (int(r[0]), r[1], r[2]))
    if kind == "path":
        if not rows:
            return (f"No call path from {src} to {target} within {MAX_DEPTH} calls in the call "
                    f"graph (direct calls, address-taken functions, global handler tables). "
                    f"It may be reached through dispatch this graph misses, or not at all.")
        layers: dict = {}
        for d, name, f, line in rows:
            layers.setdefault(int(d), []).append(f"{name} ({f}:{line})")
        out = [f"Shortest call paths {src} → {target}: {max(layers)} calls. Every function on one, by step:"]
        for d in sorted(layers):
            fs = layers[d]
            out.append(f"  {d:2d}: " + ", ".join(fs[:8]) + (f" … +{len(fs) - 8}" if len(fs) > 8 else ""))
        return "\n".join(out)
    if kind in ("callers", "callees"):
        if not rows:
            return f"No {kind} of {target} in the call graph."
        head = f"{'Callers' if kind == 'callers' else 'Callees'} of {target}" + \
               (" (depth: calls back from it)" if kind == "callers" else "") + ":"
        lines = [f"  {'d' + r[0] + ' ' if kind == 'callers' else ''}{r[1]} ({r[2]}:{r[3]})" for r in rows[:limit]]
        more = [f"  … {len(rows) - limit} more"] if len(rows) > limit else []
        return "\n".join([head] + lines + more)
    if kind == "callsites":
        if not rows:
            return f"No calls of {target} in the call graph."
        rows = sorted(rows, key=lambda r: (r[1], int(r[2])))
        lines = [f"  {r[1]}:{r[2]}  in {r[0]}" for r in rows[:limit]]
        more = [f"  … {len(rows) - limit} more"] if len(rows) > limit else []
        return "\n".join([f"Calls of {target}:"] + lines + more)
    if kind == "sinks":
        if not rows:
            return ("No memory-sink calls there." if not target or not ("/" in target or "." in target) else
                    f"No memory-sink calls in a file matching {target}. If the file is not in the database "
                    f"(an amalgamated build compiles one big file instead), try `sinks --in FUNCTION`.")
        lines = [f"  {r[2]}:{r[0]}  {r[1]}()  in {r[3]}" for r in rows[:limit]]
        more = [f"  … {len(rows) - limit} more"] if len(rows) > limit else []
        return "\n".join([f"Memory-sink calls ({len(rows)}):"] + lines + more)
    return ""


def warm(*, threads: int = 0, timeout: int = 3600) -> int:
    """Compile every question into CodeQL's compile cache (no database needed)."""
    r = run([_codeql_bin(), "query", "compile", f"--threads={threads}",
             *[str(QL_DIR / f"{k}.ql") for k in KINDS]], timeout=timeout)
    if r.returncode != 0:
        print(f"crs-trace warm: {(r.stderr or '').strip()[-600:]}", file=sys.stderr)
    return r.returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="crs-trace", description=__doc__.split("\n\n")[0])
    ap.add_argument("--db", default=None, help="CodeQL database (default: the codeql build output)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("path", help="how the harness entry reaches a function")
    p.add_argument("--to", required=True)
    p.add_argument("--from", dest="src", default=ENTRY)
    c = sub.add_parser("callers", help="who calls a function")
    c.add_argument("function")
    c.add_argument("--depth", type=int, default=2)
    e = sub.add_parser("callees", help="what a function calls")
    e.add_argument("function")
    cs = sub.add_parser("callsites", help="every call or reference to a function, with its line")
    cs.add_argument("function")
    s = sub.add_parser("sinks", help="memory-sink calls in a function or file")
    s.add_argument("--in", dest="func", default="")
    s.add_argument("--file", default="")
    sub.add_parser("warm", help="compile the queries ahead of use (image build)")
    a = ap.parse_args(argv)
    if a.cmd == "warm":
        return warm()
    try:
        if a.cmd == "path":
            (ql, ext), target, src = query("path", target=a.to, src=a.src,
                                           harness=os.environ.get("OSS_CRS_TARGET_HARNESS", "")), a.to, a.src
        elif a.cmd in ("callers", "callees", "callsites"):
            (ql, ext), target, src = query(a.cmd, target=a.function, depth=getattr(a, "depth", 2)), a.function, ENTRY
        else:
            (ql, ext), target, src = query("sinks", target=a.func, file=a.file), a.func or a.file, ENTRY
        print(render(a.cmd, evaluate(ql, ext, db_arg=a.db), target=target, src=src))
        return 0
    except TraceError as e:
        print(f"crs-trace: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

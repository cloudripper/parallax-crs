"""crs-coverage: coverage report for a corpus.

Replays the corpus through the coverage-instrumented harness, merges the raw
llvm profile, and emits an llvm-cov summary + line report.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .common import (corpus_dir, harness_cwd, have, require_harness, resolve_build_dir, run,
                     seed_from_boot)

# The target's coverage build may be instrumented by a different LLVM than the
# runner's default tools, and the profraw format is version-locked. Probe these
# llvm-profdata/llvm-cov variants and use the first that can read the profile.
_LLVM_SUFFIXES = ["", "-18", "-19", "-17", "-20", "-16", "-15"]
REPLAY_CHUNK = 256
REPLAY_INPUT_TIMEOUT_S = 25


def _pick_llvm(profraw, scratch: Path):
    """Return (llvm-profdata, llvm-cov) able to read the profraw(s), merging
    them into `scratch`, or (None, None)."""
    raws = [str(p) for p in (profraw if isinstance(profraw, (list, tuple)) else [profraw])]
    for suf in _LLVM_SUFFIXES:
        profdata_tool, cov_tool = f"llvm-profdata{suf}", f"llvm-cov{suf}"
        if not have(profdata_tool) or not have(cov_tool):
            continue
        r = run([profdata_tool, "merge", "-sparse", *raws, "-o", str(scratch)], timeout=600)
        if r.returncode == 0:
            return profdata_tool, cov_tool
    return None, None


def _replay_once(hb: Path, args, profraw: Path, timeout: float):
    """Replay inputs once: (a profile was written, the run ended early)."""
    profraw.unlink(missing_ok=True)
    try:
        # an input that crashes or exits is written out as crash-<sha1> in the
        # working directory unless told otherwise: keep it in the scratch dir
        p = subprocess.run([str(hb), *map(str, args), "-runs=0", f"-timeout={REPLAY_INPUT_TIMEOUT_S}",
                            f"-artifact_prefix={profraw.parent}/"],
                           env={**os.environ, "LLVM_PROFILE_FILE": str(profraw)}, cwd=harness_cwd(hb),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=max(1, timeout))
        early = p.returncode != 0
    except subprocess.TimeoutExpired:
        early = True
    return profraw.is_file() and profraw.stat().st_size > 0, early


def replay_profile(hb: Path, corpus: Path, out_dir: Path, harness: str, *, timeout: float = 600,
                   chunk: int = REPLAY_CHUNK):
    """Replay `corpus` through the coverage build: (profdata, llvm-cov, info),
    or None when no profile comes out (not a coverage build, no tools).

    One run over the directory when it can. An input that makes the harness
    exit or crash ends a libFuzzer run through _Exit, which skips the profile
    write, so the whole replay is lost (sqlite3's shell harness loses every
    snapshot that way). Then the corpus is replayed in chunks, a chunk that
    loses its profile is split, and an input that loses it alone is left out
    (info["dropped"])."""
    deadline = time.monotonic() + timeout
    parts = out_dir / f".{harness}.profraw.d"
    shutil.rmtree(parts, ignore_errors=True)
    parts.mkdir(parents=True)
    try:
        info = {"runs": 1, "dropped": 0, "chunked": False}
        whole = parts / "all.profraw"
        ok, early = _replay_once(hb, [corpus], whole, timeout)
        raws = [whole] if ok else []
        if not ok and early:
            info["chunked"] = True
            files = sorted(f for f in Path(corpus).iterdir() if f.is_file())
            queue = [files[i:i + chunk] for i in range(0, len(files), chunk)]
            while queue and time.monotonic() < deadline:
                part = queue.pop(0)
                info["runs"] += 1
                pr = parts / f"{info['runs']}.profraw"
                ok, _ = _replay_once(hb, part, pr, deadline - time.monotonic())
                if ok:
                    raws.append(pr)
                elif len(part) > 1:
                    queue[:0] = [part[:len(part) // 2], part[len(part) // 2:]]
                else:
                    info["dropped"] += 1
            info["unreplayed"] = sum(len(q) for q in queue)
        if not raws:
            return None
        profdata = out_dir / f"{harness}.profdata"
        profdata_tool, cov_tool = _pick_llvm(raws, profdata)
        if profdata_tool is None:
            return None
        return profdata, cov_tool, info
    finally:
        shutil.rmtree(parts, ignore_errors=True)


def _generate_native(harness: str, corpus: Path, *, build_dir, out_dir: Path, timeout: int) -> Path:
    bd = resolve_build_dir("coverage", build_dir)
    hb = require_harness(bd, harness)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Replay the corpus (-runs=0 => no fuzzing, just execute provided inputs).
    got = replay_profile(hb, corpus, out_dir, harness, timeout=timeout)
    if got is None:
        raise SystemExit(
            "no coverage profile: not a coverage build, or no llvm-profdata/llvm-cov "
            "matching the coverage build's clang")
    profdata, cov_tool, info = got
    if info["dropped"]:
        print(f"[crs-coverage] {info['dropped']} input(s) left out: each ends the harness "
              f"(exit or crash) before the profile is written", file=sys.stderr)

    # Per-file + total numbers from JSON (robust vs. the wide, wrapping text table).
    files, totals = _cov_export(cov_tool, hb, profdata)
    # Annotate only PROJECT source the harness actually REACHED (covered > 0).
    # This is a reachability guard: a 0%-coverage file may be genuinely
    # unreachable from this harness, not a gap worth chasing — coverage can't
    # distinguish "not hit yet" from "can't be hit", so we don't surface it as a
    # target. Order by MISSED lines (count - covered) so the biggest reachable
    # gaps lead; fully-covered files sort to the bottom (missed = 0). (A full
    # `llvm-cov show` would also dump 0%-coverage files and system headers — noise.)
    gap_files = sorted(
        (f for f in files if f["covered"] > 0 and _is_project_src(f["name"])),
        key=lambda f: (f["count"] - f["covered"], -f["pct"]), reverse=True)

    full_report = run([cov_tool, "report", str(hb), f"-instr-profile={profdata}"], timeout=300)

    # Annotate ALL reached project files (no cap) — biggest gap first.
    show_files = [f["name"] for f in gap_files]
    detail = run([cov_tool, "show", str(hb), f"-instr-profile={profdata}",
                  "-format=text", "-use-color=0", *show_files], timeout=max(timeout, 600)) \
        if show_files else None

    report_txt = out_dir / f"{harness}.coverage.txt"
    report_txt.write_text(
        (full_report.stdout or "")
        + "\n\n=== line annotations (reached project files, biggest gap first) ===\n"
        + (detail.stdout if detail else "(no reached project source)\n"))

    _print_native_summary(harness, totals, gap_files)
    print(f"[crs-coverage] full report (summary + annotations) -> {report_txt}")
    return report_txt


# Coverage-mapping paths for the harness's own project live under /src; skip the
# toolchain/system headers that pad the report with `#define` noise.
_SYS_PREFIXES = ("/usr/", "/lib/", "/opt/", "/work/llvm", "/src/llvm-project")


def _is_project_src(path: str) -> bool:
    return bool(path) and not path.startswith(_SYS_PREFIXES)


def _cov_export(cov_tool: str, hb: Path, profdata: Path, *, timeout: int = 300):
    """Return (per-file list, totals dict) via `llvm-cov export -summary-only`."""
    r = run([cov_tool, "export", str(hb), f"-instr-profile={profdata}",
             "-summary-only"], timeout=timeout)
    try:
        data = json.loads(r.stdout or "{}")["data"][0]
    except (ValueError, KeyError, IndexError):
        return [], {}
    files = []
    for f in data.get("files", []):
        ln = (f.get("summary") or {}).get("lines") or {}
        files.append({"name": f.get("filename", ""),
                      "covered": ln.get("covered", 0), "count": ln.get("count", 0),
                      "pct": ln.get("percent", 0.0)})
    return files, data.get("totals", {})


def _print_native_summary(harness: str, totals: dict, gap_files: list) -> None:
    ln = totals.get("lines", {}); rg = totals.get("regions", {}); fn = totals.get("functions", {})
    print(f"[crs-coverage] {harness}: lines {ln.get('percent', 0):.1f}% "
          f"({ln.get('covered', 0)}/{ln.get('count', 0)}), "
          f"regions {rg.get('percent', 0):.1f}%, functions {fn.get('percent', 0):.1f}%")
    print(f"[crs-coverage] {len(gap_files)} reached project file(s); biggest gaps "
          f"(reached, but most lines still missed):")
    for f in gap_files[:12]:
        rel = f["name"].split("/src/", 1)[-1]
        missed = f["count"] - f["covered"]
        print(f"    {rel:<46} {f['pct']:5.1f}%  ({missed} missed of {f['count']} lines)")
    print(f"[crs-coverage] full per-file table + line annotations for ALL "
          f"{len(gap_files)} reached file(s) in the report.")


FUNCTIONS_SCHEMA = "executed-functions/v1"


def function_counts(harness: str, corpus: Path, *, out_dir: Path, build_dir=None,
                    timeout: int = 600) -> Path | None:
    """Replay `corpus` through the coverage build and write
    <out_dir>/<harness>.functions.json (executed-functions/v1): every function
    the coverage mapping knows, with how often it ran. It is the evidence for
    ranking static candidates by what the harness actually executes (a line
    run on attacker bytes is reachability shown, not inferred). None when
    there is no coverage build, no corpus, or a step fails or times out; it
    never raises."""
    t0 = time.monotonic()
    try:
        if not any(Path(corpus).iterdir()):
            return None
        bd = resolve_build_dir("coverage", build_dir)
        hb = require_harness(bd, harness)
        out_dir.mkdir(parents=True, exist_ok=True)
        got = replay_profile(hb, corpus, out_dir, harness, timeout=timeout)
        if got is None:
            return None                       # not a coverage build (the asan fallback), no tools
        profdata, cov_tool, info = got
        r = run([cov_tool, "export", str(hb), f"-instr-profile={profdata}", "-skip-expansions"],
                timeout=timeout)
        data = json.loads(r.stdout or "{}")["data"][0]
    except (SystemExit, OSError, ValueError, KeyError, IndexError, subprocess.TimeoutExpired):
        return None
    funcs = [{"name": f.get("name", ""), "file": (f.get("filenames") or [""])[0],
              "count": f.get("count", 0)} for f in data.get("functions", [])]
    doc = {"schema": FUNCTIONS_SCHEMA, "harness": harness, "corpus_files": sum(1 for _ in Path(corpus).iterdir()),
           "functions": len(funcs), "executed": sorted((f for f in funcs if f["count"] > 0),
                                                       key=lambda f: -f["count"]),
           "replay": info, "seconds": round(time.monotonic() - t0, 1), "ts": int(time.time())}
    out = out_dir / f"{harness}.functions.json"
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc))
    os.replace(tmp, out)
    profdata.unlink(missing_ok=True)          # big; the summary is what is kept
    return out


def generate(harness: str, corpus: Path, *, build_dir=None,
             out_dir: Path = Path("/work/coverage-report"), timeout: int = 900) -> Path:
    """Run coverage over `corpus`; write report to out_dir; return its path."""
    return _generate_native(harness, corpus, build_dir=build_dir, out_dir=out_dir, timeout=timeout)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="crs-coverage", description="Generate an llvm-cov coverage report for a corpus.")
    ap.add_argument("--harness", default=os.environ.get("OSS_CRS_TARGET_HARNESS"),
                    help="Harness binary name (default: $OSS_CRS_TARGET_HARNESS)")
    ap.add_argument("--corpus", type=Path, default=None,
                    help="Directory of inputs to replay (default: canonical "
                         "/artifacts/corpus/<harness>, seeded from boot seeds)")
    ap.add_argument("--build-dir", default=None, help="Dir with coverage harness (default: coverage build via libCRS)")
    ap.add_argument("--out-dir", type=Path, default=Path("/work/coverage-report"))
    ap.add_argument("--timeout", type=int, default=900)
    args = ap.parse_args(argv)
    if not args.harness:
        print("crs-coverage: no harness (pass --harness <H> or set $OSS_CRS_TARGET_HARNESS)",
              file=sys.stderr)
        return 2

    corpus = args.corpus or corpus_dir(args.harness)
    # Make sure the pool reflects at least the boot seeds before measuring.
    seed_from_boot(corpus)
    if not corpus.exists() or not any(p.is_file() for p in corpus.iterdir()):
        print(f"corpus is empty: {corpus} — run `crs-fuzz start` "
              f"first, or pass --corpus <dir>", file=sys.stderr)
        return 2
    generate(args.harness, corpus, build_dir=args.build_dir, out_dir=args.out_dir, timeout=args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

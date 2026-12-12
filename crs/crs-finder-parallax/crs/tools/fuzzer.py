"""crs-fuzz: run a libFuzzer harness in fork mode — long-running or foreground.

Drives the harness over the shared corpus (`/artifacts/corpus/<harness>`),
writing crashes to the PoV dir ($CRS_POV_DIR, default /artifacts/povs; the
finder's manifest points it at the candidate dir the promoter triages):

  * Long-running (preferred): `crs-fuzz start --harness H` launches ONE background
    fuzzer that runs until stopped (or the run ends). It runs with `-reload=1`, so
    it CONTINUOUSLY picks up new seed files dumped into the corpus dir — no restart
    needed. Add seeds while it runs with:
      `crs-fuzz add-seeds --harness H <dir>`  (coverage-merges <dir> into the live
                                               corpus; the running fuzzer reloads)
    Manage with `crs-fuzz status|stop --harness H`.
  * Foreground, bounded:  `crs-fuzz --harness H --seconds N`  (blocks N seconds)
                          `crs-fuzz --harness H --merge`      (minimize the corpus)

The seed-generation loop: start the long-running fuzzer once, then keep
generating seeds and `add-seeds`-ing them while measuring coverage — the fuzzer
reloads the corpus on its own, so there is no constant stop/restart cycle.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .common import (available_cpus, corpus_dir, harness_cwd, require_harness,
                     resolve_build_dir, run, seed_from_boot, set_affinity)

# Where background-fuzzer pidfiles + logs live (one per harness).
FUZZ_RUNDIR = Path(os.environ.get("CRS_FUZZ_RUNDIR", "/work/agent/fuzz"))
POV_DEFAULT = Path(os.environ.get("CRS_POV_DIR", "/artifacts/povs"))
_CRASH_PREFIXES = ("crash", "oom", "timeout", "leak")


# What a target's own build ships for its harness, by OSS-Fuzz convention:
# <harness>_seed_corpus.zip, <harness>.options ([libfuzzer] key = value) and
# the dictionary it names (often <harness>.dict). The fuzzer seeds from them
# so it does not start from an empty corpus while they sit in /out.
# Per-input timeout when the target names none. libFuzzer's own default is
# 1200 s: one hanging input holds a fork worker for 20 minutes. OSS-Fuzz runs
# with 25.
DEFAULT_TIMEOUT_S = 25
# Spend less of the entropic schedule on inputs that are slow to run. Deep
# paths are slow (lcms' transforms: ~100 exec/s from a seeded start); on lcms
# virtual_profile it gave ~10x the executions and slightly more coverage in
# 40 minutes (3,510 vs 3,485 edges). A target's .options or an explicit flag
# overrides it.
DEFAULT_EXTRA = {"entropic_scale_per_exec_time": "1"}
SEED_ZIP_MAX_FILES = 20000
# Source-tree seeds: projects ship sample inputs (test files, profiles, data
# files). Every non-code file is a candidate and the harness decides: a
# coverage merge keeps only those that reach new code. Starting edges with
# them: file loaddb 223 -> 757, sqlite3 +18%, lcms +15%, libssh2 0 -> 124,
# libexif +0.
SOURCE_POOL_MAX_FILES = 5000
SOURCE_POOL_MAX_BYTES = 1 << 20
_POOL_SKIP_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".inc", ".s", ".asm",
                  ".py", ".pyc", ".sh", ".bash", ".pl", ".pm", ".rb", ".lua", ".tcl", ".java", ".js",
                  ".ts", ".go", ".rs", ".cs", ".m", ".mm", ".swift", ".kt", ".php", ".awk", ".sed",
                  ".el", ".vim", ".cmake", ".am", ".in", ".ac", ".m4", ".mk", ".make", ".mak",
                  ".ninja", ".gn", ".gni", ".bazel", ".bzl", ".o", ".a", ".so", ".la", ".lo",
                  ".dylib", ".dll", ".exe", ".obj", ".md", ".rst", ".adoc", ".tex", ".man", ".1",
                  ".3", ".texi", ".info", ".pdf", ".patch", ".diff", ".orig", ".rej", ".yml",
                  ".yaml", ".toml", ".cfg", ".ini", ".def", ".map", ".sym", ".vcxproj", ".sln",
                  ".pbxproj", ".plist"}
_POOL_SKIP_NAMES = {"Makefile", "CMakeLists.txt", "configure", "README", "LICENSE", "COPYING",
                    "AUTHORS", "NEWS", "ChangeLog", "INSTALL", "TODO", "Dockerfile", "meson.build"}
_POOL_SKIP_DIRS = {".git", ".svn", ".hg", "build", "out", "node_modules", "__pycache__",
                   "autom4te.cache"}
SEED_MAX_BYTES = 1 << 20
# options the CRS sets itself; a target's .options file does not override them
_OWN_OPTIONS = {"fork", "jobs", "workers", "artifact_prefix", "reload", "ignore_crashes",
                "ignore_timeouts", "ignore_ooms", "max_total_time", "close_fd_mask",
                "detect_leaks", "seed", "runs", "dict", "exact_artifact_path"}


def seed_sources(build_dir: Path, harness: str) -> list:
    """The seed zips for `harness`: its own <harness>_seed_corpus.zip, or,
    when it has none, the ones the same build ships for its other harnesses
    (sqlite3's customfuzz3 takes SQL and has no zip; ossfuzz's 1,436 SQL
    files sit beside it). Inputs that suit the harness add coverage and are
    kept; the rest cost one execution each."""
    own = Path(build_dir) / f"{harness}_seed_corpus.zip"
    if own.is_file():
        return [own]
    return sorted(Path(build_dir).glob("*_seed_corpus.zip"))


def seed_from_build(build_dir: Path, harness: str, dst: Path) -> int:
    """Unpack the seed zips from seed_sources() into dst, named by content
    (sha1, libFuzzer's naming: idempotent, no duplicates)."""
    import hashlib
    import zipfile
    zips = seed_sources(build_dir, harness)
    if not zips:
        return 0
    dst.mkdir(parents=True, exist_ok=True)
    added, left = 0, SEED_ZIP_MAX_FILES
    for z in zips:
        try:
            with zipfile.ZipFile(z) as zf:
                for info in zf.infolist():
                    if left <= 0:
                        return added
                    if info.is_dir() or info.file_size == 0 or info.file_size > SEED_MAX_BYTES:
                        continue
                    left -= 1
                    data = zf.read(info)
                    target = dst / hashlib.sha1(data).hexdigest()
                    if not target.exists():
                        target.write_bytes(data)
                        added += 1
        except (OSError, zipfile.BadZipFile):
            continue
    return added


def build_dicts(build_dir: Path, harness: str, own) -> list:
    """The target's dictionaries for `harness`: the one its .options names
    (`own`), else <harness>.dict, else the ones the build ships for its other
    harnesses (their .options `dict =` entries and *.dict beside them)."""
    if own:
        return [own]
    bd = Path(build_dir)
    if (bd / f"{harness}.dict").is_file():
        return [str(bd / f"{harness}.dict")]
    found = []
    for o in sorted(bd.glob("*.options")):
        d = build_options(bd, o.stem).get("dict")
        if d and d not in found:
            found.append(d)
    for d in sorted(bd.glob("*.dict")):
        if str(d) not in found:
            found.append(str(d))
    return found


def build_options(build_dir: Path, harness: str) -> dict:
    """The [libfuzzer] section of <harness>.options, keys we set ourselves left
    out; `dict` resolved to a path beside the binary when it exists."""
    import configparser
    p = Path(build_dir) / f"{harness}.options"
    out: dict = {}
    if not p.is_file():
        return out
    cp = configparser.ConfigParser()
    try:
        cp.read_string(p.read_text(errors="replace"))
    except configparser.Error:
        return out
    if cp.has_section("libfuzzer"):
        for k, v in cp.items("libfuzzer"):
            if k == "dict":
                d = Path(build_dir) / v
                if d.is_file():
                    out["dict"] = str(d)
            elif k not in _OWN_OPTIONS:
                out[k] = v
    return out


def merge_dicts(paths, out: Path) -> Path | None:
    """One -dict file from several (libFuzzer takes one); None if all empty."""
    lines, seen = [], set()
    for p in paths:
        if not p or not Path(p).is_file():
            continue
        for ln in Path(p).read_text(errors="replace").splitlines():
            key = ln.strip()
            if key and not key.startswith("#") and key not in seen:
                seen.add(key)
                lines.append(key)
    if not lines:
        return None
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n")
    return out


def _fuzz_cpus() -> list[int]:
    """Use the complete production CRS allocation for libFuzzer workers."""
    return available_cpus() or [0]


def _build_cmd(hb, corpus: Path, pov_out: Path, *, seconds: int, jobs: int,
               max_len, dict_path, extra) -> list:
    """The libFuzzer fork-mode argv shared by foreground and background runs."""
    cmd = [
        hb, str(corpus),
        f"-artifact_prefix={pov_out}/",
        f"-fork={jobs}",
        # Reload the corpus dir periodically so a long-running fuzzer picks up seeds
        # dumped in by `add-seeds` (or written directly) WITHOUT a restart.
        "-reload=1",
        "-ignore_crashes=1",
        "-ignore_timeouts=1",
        "-ignore_ooms=1",
    ]
    # seconds<=0 => run until stopped (the long-running fuzzer); otherwise cap it.
    if seconds and seconds > 0:
        cmd.append(f"-max_total_time={seconds}")
    if max_len is not None:
        # libFuzzer -max_len (bytes) caps the size of MUTATED inputs. With a
        # startup corpus and -max_len UNSET, libFuzzer auto-sizes it to the largest
        # seed (the 4096 default only applies with no seeds); setting it BELOW a
        # seed's size SILENTLY TRUNCATES that seed. Use it to ENLARGE the cap.
        cmd.append(f"-max_len={max_len}")
    if dict_path is not None:
        if not Path(dict_path).exists():
            print(f"[crs-fuzz] warning: dict not found, ignoring: {dict_path}", file=sys.stderr)
        else:
            cmd.append(f"-dict={dict_path}")
    # libFuzzer/ASan flags: don't fail on leaks, and isolate stdout/stderr fds.
    cmd += ["-detect_leaks=0", "-close_fd_mask=3"]
    if extra:
        cmd += list(extra)
    return cmd


def fuzz(harness: str, *, corpus: Path, pov_out: Path, build_dir=None,
         seconds: int = 300, jobs: int | None = None,
         max_len: int | None = None, dict_path: Path | None = None,
         extra=None) -> int:
    """Fuzz `harness` for `seconds` in the FOREGROUND; crashes land in pov_out."""
    bd = resolve_build_dir("asan", build_dir)
    hb = require_harness(bd, harness)
    corpus.mkdir(parents=True, exist_ok=True)
    pov_out.mkdir(parents=True, exist_ok=True)
    seed_from_boot(corpus)  # a fresh corpus shouldn't be empty
    fuzz_cpus = _fuzz_cpus()
    if jobs is None:
        jobs = len(fuzz_cpus)

    cmd = _build_cmd(hb, corpus, pov_out, seconds=seconds, jobs=jobs,
                     max_len=max_len, dict_path=dict_path, extra=extra)
    r = run(cmd, timeout=seconds + 120, capture=False, cwd=harness_cwd(hb))

    crashes = sorted(p.name for p in pov_out.glob("crash-*"))
    print(f"[crs-fuzz] {harness}: {len(crashes)} crash artifact(s); "
          f"corpus={_count(corpus)} (PoVs + seeds auto-submit)")
    return r.returncode


def merge_corpus(harness: str, *, build_dir=None, timeout: int = 900) -> int:
    """Minimize the canonical corpus in place via libFuzzer `-merge=1`.

    Keeps a minimal subset of inputs preserving the same edge coverage.
    Returns the post-merge input count. Stops any running background fuzzer first (can't safely merge a
    live corpus).
    """
    _stop_if_running(harness)
    bd = resolve_build_dir("asan", build_dir)
    hb = require_harness(bd, harness)
    corpus = corpus_dir(harness)
    seed_from_boot(corpus)
    before = _count(corpus)

    # `-merge=1 OUT IN`: write the minimal covering subset of IN into OUT, then
    # swap it back in (merge into a sibling temp dir so the swap is a local move).
    tmp = Path(tempfile.mkdtemp(prefix=f".merge-{_slug(harness)}-", dir=str(corpus.parent)))
    try:
        cmd = [hb, str(tmp), str(corpus), "-merge=1", "-detect_leaks=0", "-close_fd_mask=3"]
        run(cmd, timeout=timeout, capture=False, cwd=harness_cwd(hb))
        merged = [p for p in tmp.iterdir() if p.is_file()]
        if merged:  # only swap if the merge produced a covering set
            for p in corpus.iterdir():
                if p.is_file():
                    p.unlink()
            for p in merged:
                shutil.move(str(p), str(corpus / p.name))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    after = _count(corpus)
    print(f"[crs-fuzz] merge {harness}: {before} -> {after} input(s) "
          f"(minimal covering set)")
    return after


# ===========================================================================
# Long-running fuzzer lifecycle (start / status / add-seeds / stop)
# ===========================================================================
def _slug(harness: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", harness)


def _pidfile(harness: str) -> Path:
    return FUZZ_RUNDIR / f"{_slug(harness)}.json"


def _logfile(harness: str) -> Path:
    return FUZZ_RUNDIR / f"{_slug(harness)}.log"


def _read_state(harness: str) -> dict | None:
    pf = _pidfile(harness)
    if not pf.exists():
        return None
    try:
        return json.loads(pf.read_text())
    except (ValueError, OSError):
        return None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, just not signalable by us (won't happen as root)
    return True


def _count(d: Path) -> int:
    return sum(1 for p in d.iterdir() if p.is_file()) if d.is_dir() else 0


def _count_crashes(pov_out: Path) -> int:
    if not pov_out.exists():
        return 0
    return sum(1 for p in pov_out.iterdir()
               if p.is_file() and p.name.split("-", 1)[0] in _CRASH_PREFIXES)


def _kill_group(pid: int) -> None:
    """SIGTERM then SIGKILL the fuzzer's process group (parent + fork workers)."""
    if not _alive(pid):
        return
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    for _ in range(25):  # up to ~5s for a graceful stop
        if not _alive(pid):
            return
        time.sleep(0.2)
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _stop_if_running(harness: str) -> None:
    state = _read_state(harness)
    if state and _alive(state.get("pid", -1)):
        _kill_group(state["pid"])
    _pidfile(harness).unlink(missing_ok=True)


def start(harness: str, *, seconds: int, jobs=None, max_len=None, dict_path=None,
          build_dir=None, pov_out: Path = POV_DEFAULT, extra=None) -> int:
    """Launch a background fuzzer for `harness` (detached process group)."""
    state = _read_state(harness)
    if state and _alive(state.get("pid", -1)):
        print(f"[crs-fuzz] a long-running fuzzer is already running for {harness} "
              f"(pid={state['pid']}). It auto-reloads new corpus files — just "
              f"`crs-fuzz add-seeds --harness {harness} <dir>` to feed it (no "
              f"restart). Use `crs-fuzz stop` to end it.", file=sys.stderr)
        return 1

    bd = resolve_build_dir("asan", build_dir)
    hb = require_harness(bd, harness)
    corpus = corpus_dir(harness)
    corpus.mkdir(parents=True, exist_ok=True)
    pov_out.mkdir(parents=True, exist_ok=True)
    seed_from_boot(corpus)
    seeded = seed_from_build(bd, harness, corpus)
    opts = build_options(bd, harness)
    FUZZ_RUNDIR.mkdir(parents=True, exist_ok=True)
    target_dicts = build_dicts(bd, harness, opts.pop("dict", None))
    merged = merge_dicts([*target_dicts, dict_path], FUZZ_RUNDIR / f"{harness}.dict")
    if max_len is None and "max_len" in opts:
        max_len = opts.pop("max_len")
    opts.pop("max_len", None)
    extra = [f"-{k}={v}" for k, v in opts.items()] + list(extra or [])
    if not any(str(x).startswith("-timeout=") for x in extra):
        extra.append(f"-timeout={DEFAULT_TIMEOUT_S}")
    for k, v in DEFAULT_EXTRA.items():
        if not any(str(x).startswith(f"-{k}=") for x in extra):
            extra.append(f"-{k}={v}")
    fuzz_cpus = _fuzz_cpus()
    if jobs is None:
        jobs = len(fuzz_cpus)

    cmd = [str(c) for c in _build_cmd(hb, corpus, pov_out, seconds=seconds,
                                      jobs=jobs, max_len=max_len,
                                      dict_path=merged, extra=extra)]
    if seeded:
        print(f"[crs-fuzz] seeded {seeded} input(s) from "
              f"{', '.join(z.name for z in seed_sources(bd, harness))}", file=sys.stderr)
    if target_dicts:
        print(f"[crs-fuzz] dictionary: {', '.join(Path(d).name for d in target_dicts)}"
              f"{' + cull' if dict_path else ''}", file=sys.stderr)
    log = open(_logfile(harness), "ab")
    # start_new_session=True -> the child leads a new session/process group, so its
    # pid is the group id and killpg(pid) reaps the fork workers too. Pin the whole
    # campaign to the container's cores (fork workers inherit the affinity mask).
    proc = subprocess.Popen(cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                            start_new_session=True, close_fds=True, cwd=harness_cwd(hb),
                            preexec_fn=lambda: set_affinity(fuzz_cpus))
    _pidfile(harness).write_text(json.dumps({
        "pid": proc.pid, "started": time.time(), "seconds": seconds,
        "log": str(_logfile(harness)), "corpus_at_start": _count(corpus),
    }))
    life = f"self-stops after {seconds}s" if seconds and seconds > 0 else "runs until stopped"
    print(f"[crs-fuzz] started long-running fuzzer for {harness}: pid={proc.pid}, "
          f"-fork={jobs} on cpus {fuzz_cpus}, -reload=1 ({life}), "
          f"corpus={_count(corpus)}, log {_logfile(harness)}. "
          f"Feed it with `crs-fuzz add-seeds`.")
    return 0


HEALTH_TAIL_BYTES = 1 << 16


def health(harness: str) -> dict | None:
    """The background fuzzer's latest coverage, from its log's tail: {seconds,
    cov, corpus, target_exited} (target_exited counts "fuzz target exited" in
    the tail), or None when no fuzzer was started. It lets a fuzzer that
    reaches no code be noticed while the run is still going."""
    state = _read_state(harness)
    if not state:
        return None
    try:
        with open(_logfile(harness), "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - HEALTH_TAIL_BYTES))
            tail = f.read().decode("utf-8", "replace")
    except OSError:
        tail = ""
    last = re.findall(r"cov: (\d+) ft: \d+ corp: (\d+)", tail)
    return {"seconds": round(time.time() - state.get("started", time.time())),
            "cov": int(last[-1][0]) if last else None,
            "corpus": int(last[-1][1]) if last else None,
            "target_exited": tail.count("fuzz target exited")}


def status(harness: str, *, pov_out: Path = POV_DEFAULT) -> int:
    """Report whether the background fuzzer is running, and corpus/crash counts."""
    corpus = corpus_dir(harness)
    n, crashes = _count(corpus), _count_crashes(pov_out)
    state = _read_state(harness)
    if not state:
        print(f"[crs-fuzz] {harness}: no background fuzzer running. "
              f"corpus={n}, crashes={crashes}.")
        return 0
    elapsed = time.time() - state.get("started", time.time())
    if _alive(state.get("pid", -1)):
        grew = n - state.get("corpus_at_start", n)
        secs = state.get("seconds", 0)
        life = f"self-stops at {secs}s" if secs and secs > 0 else "runs until stopped"
        print(f"[crs-fuzz] {harness}: RUNNING pid={state['pid']} for {elapsed:.0f}s "
              f"({life}); corpus={n} (+{grew} since start), crashes={crashes}; "
              f"log {state.get('log')}. Feed it with `crs-fuzz add-seeds`.")
    else:
        _pidfile(harness).unlink(missing_ok=True)
        print(f"[crs-fuzz] {harness}: fuzzer not running (ended after ~{elapsed:.0f}s). "
              f"corpus={n}, crashes={crashes}. `crs-fuzz start` to run again.")
    return 0


def stop(harness: str, *, pov_out: Path = POV_DEFAULT) -> int:
    """Stop the long-running fuzzer (PoVs + seeds auto-submit on their own)."""
    state = _read_state(harness)
    if not state:
        print(f"[crs-fuzz] {harness}: no fuzzer to stop.")
        return 0
    _kill_group(state.get("pid", -1))
    _pidfile(harness).unlink(missing_ok=True)
    elapsed = time.time() - state.get("started", time.time())
    corpus = corpus_dir(harness)
    crashes = _count_crashes(pov_out)
    print(f"[crs-fuzz] stopped {harness} after {elapsed:.0f}s; "
          f"corpus={_count(corpus)}, crashes={crashes}")
    return 0


def source_pool(source, out: Path, *, max_files: int = SOURCE_POOL_MAX_FILES) -> int:
    """Copy every non-code file of the source tree (at most SOURCE_POOL_MAX_BYTES
    each) flat into `out`, as merge candidates. Returns how many."""
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    for root, dirs, files in os.walk(source):
        dirs[:] = sorted(d for d in dirs if d not in _POOL_SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            if (name in _POOL_SKIP_NAMES or name.startswith(".")
                    or Path(name).suffix.lower() in _POOL_SKIP_EXT):
                continue
            f = Path(root) / name
            try:
                if f.is_symlink() or not (0 < f.stat().st_size <= SOURCE_POOL_MAX_BYTES):
                    continue
                (out / f"src-{n:05d}").write_bytes(f.read_bytes())
            except OSError:
                continue
            n += 1
            if n >= max_files:
                return n
    return n


def seed_from_source(harness: str, source, *, build_dir=None, timeout: int = 1800) -> tuple:
    """Merge the source tree's coverage-adding files into the live corpus.
    (pool size, files added). Runs beside a started fuzzer (-reload=1)."""
    pool = FUZZ_RUNDIR / f"{harness}.source-pool"
    shutil.rmtree(pool, ignore_errors=True)
    n = source_pool(Path(source), pool)
    if not n:
        return 0, 0
    corpus = corpus_dir(harness)
    before = _count(corpus)
    try:
        after = add_seeds(harness, pool, build_dir=build_dir, timeout=timeout)
    finally:
        shutil.rmtree(pool, ignore_errors=True)
    return n, after - before


def add_seeds(harness: str, candidate, *, build_dir=None, timeout: int = 900) -> int:
    """Coverage-merge `candidate` seeds into the live corpus WITHOUT a restart.

    Runs `harness -merge=1 <corpus> <candidate>`: adds only the coverage-increasing
    inputs from `candidate` into the canonical corpus dir. A long-running fuzzer
    started with `-reload=1` then picks them up on its own — this is how you feed
    newly generated seeds to the running fuzzer (no stop/restart). Returns the
    post-merge corpus count.
    """
    cand = Path(candidate)
    if not cand.is_dir():
        raise SystemExit(f"add-seeds: candidate dir not found: {cand}")
    bd = resolve_build_dir("asan", build_dir)
    hb = require_harness(bd, harness)
    corpus = corpus_dir(harness)
    corpus.mkdir(parents=True, exist_ok=True)
    before = _count(corpus)

    # `-merge=1 OUT IN`: fold IN's coverage-increasing units into OUT (the live
    # corpus), keeping OUT's existing files. New files appear in the corpus dir,
    # which the running fuzzer reloads.
    # -timeout: one hanging candidate would otherwise hold the merge for
    # libFuzzer's default 1200 s
    cmd = [hb, str(corpus), str(cand), "-merge=1", "-detect_leaks=0", "-close_fd_mask=3",
           f"-timeout={DEFAULT_TIMEOUT_S}", "-rss_limit_mb=2560"]
    run(cmd, timeout=timeout, capture=False, cwd=harness_cwd(hb))

    after = _count(corpus)
    print(f"[crs-fuzz] add-seeds {harness}: corpus {before} -> {after} "
          f"(+{after - before} coverage-increasing); the running fuzzer will reload them.")
    return after


# ===========================================================================
# CLI
# ===========================================================================
_LIFECYCLE = {"start", "status", "stop", "add-seeds"}


def _lifecycle_main(cmd: str, rest) -> int:
    ap = argparse.ArgumentParser(prog=f"crs-fuzz {cmd}")
    ap.add_argument("--harness", default=os.environ.get("OSS_CRS_TARGET_HARNESS"),
                    help="Harness binary name (default: $OSS_CRS_TARGET_HARNESS)")
    ap.add_argument("seeds_dir", nargs="?", default=None,
                    help="(add-seeds) directory of candidate seeds to merge into the live corpus")
    ap.add_argument("--seconds", type=int, default=0,
                    help="(start) optional self-stop cap; default 0 = run until stopped")
    ap.add_argument("--jobs", type=int, default=None, help="fork workers (default: OSS_CRS_CPUSET)")
    ap.add_argument("--max-len", type=int, default=None, help="libFuzzer -max_len (bytes)")
    ap.add_argument("--dict", dest="dict_path", type=Path, default=None, help="libFuzzer -dict file")
    ap.add_argument("--build-dir", default=None, help="Dir with asan harness (default: /out or libCRS)")
    ap.add_argument("--pov-out", type=Path, default=POV_DEFAULT)
    a, extra = ap.parse_known_args(rest)
    if not a.harness:
        print("crs-fuzz: no harness (pass --harness <H> or set $OSS_CRS_TARGET_HARNESS)",
              file=sys.stderr)
        return 2

    if cmd == "start":
        return start(a.harness, seconds=a.seconds, jobs=a.jobs, max_len=a.max_len,
                     dict_path=a.dict_path, build_dir=a.build_dir, pov_out=a.pov_out, extra=extra)
    if cmd == "status":
        return status(a.harness, pov_out=a.pov_out)
    if cmd == "stop":
        return stop(a.harness, pov_out=a.pov_out)
    if cmd == "add-seeds":
        if not a.seeds_dir:
            print("crs-fuzz add-seeds: missing <dir> of candidate seeds", file=sys.stderr)
            return 2
        return add_seeds(a.harness, a.seeds_dir, build_dir=a.build_dir)
    return 2  # unreachable


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in _LIFECYCLE:
        return _lifecycle_main(argv[0], argv[1:])

    # Flag interface: foreground bounded run, or --merge.
    ap = argparse.ArgumentParser(
        prog="crs-fuzz",
        description="Fuzz a libFuzzer harness. Foreground: --seconds N / --merge. "
                    "Long-running: crs-fuzz start|status|add-seeds|stop --harness H.")
    ap.add_argument("--harness", default=os.environ.get("OSS_CRS_TARGET_HARNESS"),
                    help="Harness binary name (default: $OSS_CRS_TARGET_HARNESS)")
    ap.add_argument("--corpus", type=Path, default=None,
                    help="Corpus dir to fuzz (default: canonical /artifacts/corpus/<harness>)")
    ap.add_argument("--merge", action="store_true",
                    help="Minimize the canonical corpus (libFuzzer -merge=1) instead of fuzzing")
    ap.add_argument("--pov-out", type=Path, default=POV_DEFAULT)
    ap.add_argument("--build-dir", default=None, help="Dir with asan harness (default: /out or libCRS)")
    ap.add_argument("--seconds", type=int, default=300)
    ap.add_argument("--jobs", type=int, default=None, help="fork workers (default: from OSS_CRS_CPUSET)")
    ap.add_argument("--max-len", type=int, default=None,
                    help="libFuzzer -max_len (bytes): caps MUTATED input size. With a startup "
                         "corpus libFuzzer auto-sizes it to the largest seed when unset; setting "
                         "it BELOW a seed's size SILENTLY TRUNCATES that seed. Use it to enlarge.")
    ap.add_argument("--dict", dest="dict_path", type=Path, default=None,
                    help="libFuzzer -dict: keyword dictionary file to bias mutations")
    args, extra = ap.parse_known_args(argv)
    if not args.harness:
        print("crs-fuzz: no harness (pass --harness <H> or set $OSS_CRS_TARGET_HARNESS)",
              file=sys.stderr)
        return 2

    if args.merge:
        merge_corpus(args.harness, build_dir=args.build_dir)
        return 0

    corpus = args.corpus or corpus_dir(args.harness)
    return fuzz(args.harness, corpus=corpus, pov_out=args.pov_out,
                build_dir=args.build_dir, seconds=args.seconds, jobs=args.jobs,
                max_len=args.max_len, dict_path=args.dict_path, extra=extra)


if __name__ == "__main__":
    raise SystemExit(main())

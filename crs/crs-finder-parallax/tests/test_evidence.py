"""Evidence kept while the run goes: atomic audit bundles, per-round refresh,
and the executed-functions coverage snapshot."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("cc_fuzzer_crc")

HARNESS_C = r"""
#include <stdint.h>
#include <stddef.h>
int reached_fn(int x) { return x * 2; }
int never_fn(int x) { return x + 7; }
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n > 0 && d[0] == 'A') return reached_fn(n);
  if (n > 1000000) return never_fn(n);
  return 0;
}
"""


def test_bundle_is_atomic_and_a_fixed_name_is_replaced(tmp_path, monkeypatch):
    from cc_fuzzer_crc import paths, report
    state = tmp_path / "state"
    (state / "crc").mkdir(parents=True)
    (state / "crc" / "a.json").write_text("{}")
    monkeypatch.setattr(paths, "state_dir", lambda: state)
    first = report.bundle(tmp_path, name="crc-report-latest", extra={"n": 1})
    (state / "crc" / "b.json").write_text("{}")
    second = report.bundle(tmp_path, name="crc-report-latest", extra={"n": 2})
    assert first == second == tmp_path / "crc-report-latest"
    assert json.loads((second / "summary.json").read_text()) == {"n": 2}
    assert (second / "state" / "crc" / "b.json").is_file()
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".crc-report")]
    stamped = report.bundle(tmp_path)
    assert stamped.name.startswith("crc-report-2") and stamped.is_dir()


def test_harvest_skips_our_bundles(tmp_path, monkeypatch):
    from crs.src import crc as finder_mod
    from types import SimpleNamespace
    import time
    work = tmp_path / "w"
    (work / "crc-report-latest" / "state").mkdir(parents=True)
    (work / "crc-report-latest" / "state" / "pov.min").write_bytes(b"x")
    (work / "mine").mkdir()
    (work / "mine" / "input.bin").write_bytes(b"y")
    queued = []
    monkeypatch.setattr(finder_mod.paths, "POV_CANDIDATES", tmp_path / "cands")
    monkeypatch.setattr(finder_mod, "_crashes_once", lambda p, h: queued.append(p.name) or False)
    me = SimpleNamespace(work_dir=work, harness="h")
    finder_mod.Finder._harvest_inputs(me, time.time() - 60)
    assert queued == ["input.bin"]


def test_checkpoint_refreshes_the_bundle_and_starts_coverage_once(monkeypatch):
    from crs.src import crc as finder_mod
    calls = {"bundle": [], "coverage": 0}

    class F(finder_mod.Finder):
        def __init__(self):
            pass

        def _bundle(self, name=None):
            calls["bundle"].append(name)

        def _coverage(self):
            calls["coverage"] += 1

    f = F()
    f._coverage_at, f._coverage_thread = 0.0, None
    monkeypatch.setattr(finder_mod, "COVERAGE_EVERY_S", 3600)
    f.checkpoint()
    f._coverage_thread.join()
    f.checkpoint()                               # coverage not due again yet
    assert calls["bundle"] == ["crc-report-latest", "crc-report-latest"]
    assert calls["coverage"] == 1


@pytest.mark.skipif(not (shutil.which("clang") and (shutil.which("llvm-cov-19") or shutil.which("llvm-cov"))),
                    reason="needs clang and llvm-cov")
def test_function_counts_on_a_real_coverage_build(tmp_path):
    from crs.tools import coverage
    bd, corpus, out = tmp_path / "build", tmp_path / "corpus", tmp_path / "out"
    bd.mkdir(), corpus.mkdir()
    src = tmp_path / "h.c"
    src.write_text(HARNESS_C)
    r = subprocess.run(["clang", "-g", "-fsanitize=fuzzer", "-fprofile-instr-generate",
                        "-fcoverage-mapping", str(src), "-o", str(bd / "h")], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"cannot build a libFuzzer coverage harness: {r.stderr[-200:]}")
    (corpus / "a").write_bytes(b"AAAA")
    (corpus / "b").write_bytes(b"zz")
    path = coverage.function_counts("h", corpus, out_dir=out, build_dir=bd)
    assert path is not None and path.name == "h.functions.json"
    doc = json.loads(path.read_text())
    executed = {f["name"] for f in doc["executed"]}
    assert doc["schema"] == coverage.FUNCTIONS_SCHEMA and doc["corpus_files"] == 2
    assert "reached_fn" in executed and "LLVMFuzzerTestOneInput" in executed
    assert "never_fn" not in executed and doc["functions"] >= 3
    assert not (out / "h.profraw").exists()


def test_function_counts_without_a_coverage_build_is_none(tmp_path):
    from crs.tools import coverage
    corpus = tmp_path / "c"
    corpus.mkdir()
    (corpus / "a").write_bytes(b"x")
    assert coverage.function_counts("h", corpus, out_dir=tmp_path / "o",
                                    build_dir=tmp_path / "missing") is None


def test_replay_splits_around_inputs_that_end_the_harness(tmp_path, monkeypatch):
    """An input that exits (sqlite3's shell: `.exit`) ends a libFuzzer run
    before the profile is written; the replay bisects around it."""
    from crs.tools import coverage
    corpus = tmp_path / "c"
    corpus.mkdir()
    for i in range(10):
        (corpus / f"{i:02d}").write_bytes(b"x")
    bad = {"03", "07"}
    calls = []

    def once(hb, args, profraw, timeout):
        names = {Path(a).name for a in args}
        calls.append(len(names))
        ends = bool(names & bad) or "c" in names           # the whole directory holds both
        if not ends:
            profraw.write_bytes(b"p")
        return not ends, ends
    monkeypatch.setattr(coverage, "_replay_once", once)
    monkeypatch.setattr(coverage, "_pick_llvm", lambda raws, out: ("llvm-profdata", "llvm-cov"))
    profdata, cov, info = coverage.replay_profile(Path("h"), corpus, tmp_path / "o", "h", chunk=4)
    assert info["chunked"] and info["dropped"] == 2 and info["unreplayed"] == 0
    assert calls[0] == 1 and max(calls[1:]) == 4
    assert not (tmp_path / "o" / ".h.profraw.d").exists()


@pytest.mark.skipif(not (shutil.which("clang") and (shutil.which("llvm-cov-19") or shutil.which("llvm-cov"))),
                    reason="needs clang and llvm-cov")
def test_function_counts_survives_an_exiting_input(tmp_path):
    from crs.tools import coverage
    bd, corpus, out = tmp_path / "build", tmp_path / "corpus", tmp_path / "out"
    bd.mkdir(), corpus.mkdir()
    src = tmp_path / "h.c"
    src.write_text(HARNESS_C.replace("int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {",
                                     "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {\n"
                                     "  if (n && d[0] == 'q') exit(0);", 1))
    if "exit(0)" not in src.read_text():
        pytest.skip("harness shape changed")
    r = subprocess.run(["clang", "-g", "-fsanitize=fuzzer", "-fprofile-instr-generate", "-include", "stdlib.h",
                        "-fcoverage-mapping", str(src), "-o", str(bd / "h")], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"cannot build a libFuzzer coverage harness: {r.stderr[-200:]}")
    (corpus / "a").write_bytes(b"AAAA")
    (corpus / "q").write_bytes(b"q")
    (corpus / "b").write_bytes(b"zz")
    path = coverage.function_counts("h", corpus, out_dir=out, build_dir=bd)
    assert path is not None
    doc = json.loads(path.read_text())
    assert doc["replay"]["chunked"] and doc["replay"]["dropped"] == 1
    assert not list(Path.cwd().glob("crash-*")) and not list(corpus.glob("crash-*"))   # no litter
    assert "reached_fn" in {f["name"] for f in doc["executed"]}

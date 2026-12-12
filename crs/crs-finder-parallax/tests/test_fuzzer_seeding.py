"""crs-fuzz starts from what the target's build ships: seeds, options, dictionary."""
from __future__ import annotations

import zipfile

from crs.tools import fuzzer


def _build(tmp_path):
    bd = tmp_path / "out"
    bd.mkdir()
    with zipfile.ZipFile(bd / "h_seed_corpus.zip", "w") as z:
        z.writestr("a.icc", b"AAAA")
        z.writestr("dup.icc", b"AAAA")                    # same content: one file
        z.writestr("sub/b.icc", b"BBBB")
        z.writestr("empty", b"")
        z.writestr("huge", b"x" * (fuzzer.SEED_MAX_BYTES + 1))
    (bd / "h.dict").write_text('"magic"\n"acsp"\n')
    (bd / "h.options").write_text("[libfuzzer]\ndict = h.dict\nmax_len = 8192\n"
                                  "timeout_exitcode = 0\nfork = 99\n")
    return bd


def test_seed_corpus_zip_is_unpacked_by_content(tmp_path):
    bd, corpus = _build(tmp_path), tmp_path / "corpus"
    assert fuzzer.seed_from_build(bd, "h", corpus) == 2
    assert fuzzer.seed_from_build(bd, "h", corpus) == 0          # idempotent
    assert fuzzer.seed_from_build(bd, "missing", tmp_path / "c2") == 2   # a sibling's zip


def test_a_harness_without_its_own_seeds_or_dict_borrows_its_siblings(tmp_path):
    """sqlite3: customfuzz3 has a .options without a dict and no seed zip;
    ossfuzz, the other harness, ships SQL seeds and sql.dict."""
    bd = tmp_path / "out"
    bd.mkdir()
    with zipfile.ZipFile(bd / "ossfuzz_seed_corpus.zip", "w") as z:
        z.writestr("1.sql", b"SELECT 1;")
        z.writestr("2.sql", b"CREATE TABLE t(a);")
    (bd / "sql.dict").write_text('"SELECT"\n')
    (bd / "ossfuzz.options").write_text("[libfuzzer]\ndict = sql.dict\ntimeout_exitcode=0\n")
    (bd / "customfuzz3.options").write_text("[libfuzzer]\ntimeout_exitcode=0\n")
    assert [z.name for z in fuzzer.seed_sources(bd, "customfuzz3")] == ["ossfuzz_seed_corpus.zip"]
    assert fuzzer.seed_from_build(bd, "customfuzz3", tmp_path / "c") == 2
    assert fuzzer.build_dicts(bd, "customfuzz3", None) == [str(bd / "sql.dict")]
    # a harness with its own keeps to its own
    with zipfile.ZipFile(bd / "customfuzz3_seed_corpus.zip", "w") as z:
        z.writestr("x", b"PRAGMA x;")
    (bd / "customfuzz3.dict").write_text('"PRAGMA"\n')
    assert [z.name for z in fuzzer.seed_sources(bd, "customfuzz3")] == ["customfuzz3_seed_corpus.zip"]
    assert fuzzer.build_dicts(bd, "customfuzz3", None) == [str(bd / "customfuzz3.dict")]
    assert fuzzer.build_dicts(bd, "ossfuzz", "/own.dict") == ["/own.dict"]


def test_options_keep_the_targets_settings_but_not_ours(tmp_path):
    bd = _build(tmp_path)
    opts = fuzzer.build_options(bd, "h")
    assert opts == {"dict": str(bd / "h.dict"), "max_len": "8192", "timeout_exitcode": "0"}


def test_dicts_merge_into_one(tmp_path):
    bd = _build(tmp_path)
    cull = tmp_path / "cull.dict"
    cull.write_text('"magic"\n# comment\n"\\x00\\x01"\n')
    out = fuzzer.merge_dicts([bd / "h.dict", cull, None], tmp_path / "m.dict")
    assert out.read_text().splitlines() == ['"magic"', '"acsp"', '"\\x00\\x01"']
    assert fuzzer.merge_dicts([None, tmp_path / "nope"], tmp_path / "x.dict") is None


def test_start_passes_the_targets_settings_and_a_timeout(tmp_path, monkeypatch):
    """The fuzzer command: seeds unpacked, .options applied, one merged dict,
    and -timeout=25 unless the target sets one."""
    bd = _build(tmp_path)
    (bd / "h").write_text("#!/bin/sh\nsleep 30\n")
    (bd / "h").chmod(0o755)
    seen = {}

    class P:
        pid = 4242

    def popen(cmd, **kw):
        seen["cmd"] = cmd
        return P()
    monkeypatch.setattr(fuzzer, "resolve_build_dir", lambda v, b: bd)
    monkeypatch.setattr(fuzzer, "corpus_dir", lambda h: tmp_path / "corpus")
    monkeypatch.setattr(fuzzer, "FUZZ_RUNDIR", tmp_path / "run")
    monkeypatch.setattr(fuzzer, "seed_from_boot", lambda d: 0)
    monkeypatch.setattr(fuzzer.subprocess, "Popen", popen)
    monkeypatch.setattr(fuzzer, "_read_state", lambda h: None)
    monkeypatch.setattr(fuzzer, "_pidfile", lambda h: tmp_path / "pid.json")
    cull = tmp_path / "cull.dict"
    cull.write_text('"cullhint"\n')
    fuzzer.start("h", seconds=0, pov_out=tmp_path / "povs", dict_path=cull)
    cmd = seen["cmd"]
    assert "-max_len=8192" in cmd and "-timeout_exitcode=0" in cmd and "-timeout=25" in cmd
    assert "-entropic_scale_per_exec_time=1" in cmd
    assert not any(a.startswith("-fork=99") for a in cmd)
    d = next(a for a in cmd if a.startswith("-dict="))[len("-dict="):]
    assert open(d).read().splitlines() == ['"magic"', '"acsp"', '"cullhint"']
    assert len(list((tmp_path / "corpus").iterdir())) == 2


def test_the_source_pool_takes_data_files_and_skips_code(tmp_path):
    src, out = tmp_path / "src", tmp_path / "pool"
    (src / "magic" / "Magdir").mkdir(parents=True)
    (src / "magic" / "Magdir" / "elf").write_text("0 string \\177ELF ELF\n")   # no extension: data
    (src / "tests").mkdir()
    (src / "tests" / "a.icc").write_bytes(b"\0\0\1\0acsp")
    (src / "lib.c").write_text("int x;")
    (src / "Makefile").write_text("all:")
    (src / ".git").mkdir()
    (src / ".git" / "HEAD").write_text("ref")
    (src / "big.bin").write_bytes(b"x" * (fuzzer.SOURCE_POOL_MAX_BYTES + 1))
    (src / "empty.dat").write_bytes(b"")
    (src / "link").symlink_to(src / "tests" / "a.icc")
    assert fuzzer.source_pool(src, out) == 2
    assert sorted(p.read_bytes()[:4] for p in out.iterdir()) == [b"\0\0\1\0", b"0 st"]
    assert fuzzer.source_pool(src, tmp_path / "p2", max_files=1) == 1


def test_source_seeds_merge_only_files_that_reach_new_code(tmp_path, monkeypatch):
    """The harness decides which source files are inputs (a coverage merge)."""
    import shutil
    import subprocess
    import pytest
    if not shutil.which("clang"):
        pytest.skip("needs clang")
    bd, src = tmp_path / "out", tmp_path / "src"
    bd.mkdir()
    src.mkdir()
    (tmp_path / "h.c").write_text(
        "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n"
        "volatile int s;\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {\n"
        "  if (n >= 5 && !memcmp(d, \"MAGIC\", 5)) { if (n > 6 && d[5] == 'x') s = 2; else s = 1; }\n"
        "  return 0;\n}\n")
    p = subprocess.run(["clang", "-g", "-fsanitize=fuzzer", str(tmp_path / "h.c"), "-o", str(bd / "h")],
                       capture_output=True)
    if p.returncode:
        pytest.skip("clang cannot build -fsanitize=fuzzer here")
    (src / "sample.dat").write_bytes(b"MAGIC payload")       # reaches new code
    (src / "other.dat").write_bytes(b"MAGIC payloa2")        # same path: redundant
    (src / "noise.txt").write_bytes(b"hello world")          # nothing new beyond the empty input
    corpus = tmp_path / "corpus" / "h"
    monkeypatch.setattr(fuzzer, "corpus_dir", lambda h: corpus)
    monkeypatch.setattr(fuzzer, "FUZZ_RUNDIR", tmp_path / "run")
    monkeypatch.setattr(fuzzer, "resolve_build_dir", lambda v, e: bd)
    (tmp_path / "run").mkdir()
    n, added = fuzzer.seed_from_source("h", src)
    assert n == 3
    assert 1 <= added <= 2                                   # MAGIC kept; redundant ones not
    assert any(f.read_bytes().startswith(b"MAGIC") for f in corpus.iterdir())
    assert not (tmp_path / "run" / "h.source-pool").exists()  # the pool is cleaned up


def test_harness_runs_from_its_build_dir_so_files_beside_it_are_found(tmp_path, monkeypatch):
    """nginx: the harness exits on every input unless the directory it
    runs in has a writable logs/, as $OUT does. Started from elsewhere, the
    fuzzer would get 0 coverage for the whole run and every seed merge would
    add 0, so both run from the build dir."""
    import os
    import stat
    from crs.tools import common
    bd = tmp_path / "out"
    (bd / "logs").mkdir(parents=True)
    hb = bd / "h"
    # merges `hb OUT IN -merge=1 ...` like libFuzzer, but only from a dir with logs/
    hb.write_text('#!/bin/sh\n[ -d logs ] && [ -w logs ] || exit 1\ncp "$2"/* "$1"/\n')
    hb.chmod(hb.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(common, "CORPUS_ROOT", tmp_path / "corpora")
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "s1").write_bytes(b"GET / HTTP/1.0\r\n\r\n")
    monkeypatch.chdir(tmp_path)                       # anywhere but the build dir
    assert fuzzer.add_seeds("h", seeds, build_dir=bd) == 1
    assert common.harness_cwd(hb) == str(bd) and os.getcwd() == str(tmp_path)


def test_fuzzer_health_reads_the_latest_coverage_from_the_log_tail(tmp_path, monkeypatch):
    """A fuzzer stuck at 0 coverage must be visible: health() gives the run
    its latest cov/corpus and the target-exited count."""
    import json
    import time
    monkeypatch.setattr(fuzzer, "FUZZ_RUNDIR", tmp_path)
    assert fuzzer.health("h") is None                           # never started
    fuzzer._pidfile("h").write_text(json.dumps({"pid": 1, "started": time.time() - 600}))
    fuzzer._logfile("h").write_text(
        "#1: cov: 0 ft: 0 corp: 0 exec/s: 0\n==7== ERROR: libFuzzer: fuzz target exited\n" * 3)
    h = fuzzer.health("h")
    assert h["cov"] == 0 and h["corpus"] == 0 and h["target_exited"] == 3 and h["seconds"] >= 599
    with open(fuzzer._logfile("h"), "a") as f:
        f.write("#9: cov: 5408 ft: 3255 corp: 121 exec/s: 5298\n")
    assert fuzzer.health("h")["cov"] == 5408

"""basecheck: the pre-delta build decides whether an out-of-diff crash was
caused by the delta (atlanta-nasm-delta-01: the diff breaks tokenize, the CPV
fires in expand_mmac_params) or is pre-existing (atlanta-faad2-delta-01)."""
from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from cc_fuzzer_core import crs
from cc_fuzzer_crc import basecheck, libcrs, policy, promote


def _git(d, *a):
    return subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True,
                          text=True).stdout


def test_reverse_diff_restores_the_pre_delta_tree(tmp_path):
    d = tmp_path / "repo"
    d.mkdir()
    _git(d, "init", "-q")
    (d / "a.c").write_text("int a(int i) {\n    if (i < 0 || i > 8) return 0;\n    return i;\n}\n")
    (d / "gone.h").write_text("#define GONE 1\n")
    _git(d, "add", "-A")
    _git(d, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base")
    base = {p: (d / p).read_text() for p in ("a.c", "gone.h")}
    (d / "a.c").write_text("int a(int i) {\n    if (i > 8) return 0;\n    return i;\n}\n")
    (d / "gone.h").unlink()
    (d / "new.c").write_text("int n;\n")
    _git(d, "add", "-A")
    delta = _git(d, "diff", "--cached", "HEAD")
    _git(d, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "delta")
    rev = basecheck.reverse_diff(delta)
    assert basecheck.reverse_diff(rev) == delta
    (tmp_path / "rev.diff").write_text(rev)
    _git(d, "apply", str(tmp_path / "rev.diff"))
    assert {p: (d / p).read_text() for p in ("a.c", "gone.h")} == base
    assert not (d / "new.c").exists()


def _resp(rc, out="", rebuild=""):
    return libcrs.Response(rc, out, "", Path("."), rebuild)


@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(basecheck, "_state_path", lambda: tmp_path / "base-build.json")
    monkeypatch.setattr(basecheck.paths, "crc_dir", lambda: tmp_path)
    return tmp_path


UAR = ("==1==ERROR: AddressSanitizer: stack-use-after-return on address 0x1\n"
       "    #0 0x1 in expand_mmac_params /src/nasm/asm/preproc.c:5373:11\n"
       "SUMMARY: AddressSanitizer: stack-use-after-return /src/nasm/asm/preproc.c:5373:11 "
       "in expand_mmac_params\n")
LEAK = ("==1==ERROR: LeakSanitizer: detected memory leaks\n"
        "    #0 0x1 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:68:3\n"
        "    #1 0x1 in nasm_malloc /src/nasm/nasmlib/alloc.c:55:9\n"
        "SUMMARY: AddressSanitizer: 93480 byte(s) leaked in 11 allocation(s).\n")


def test_verdict_compares_the_crash_on_the_pre_delta_build(state_dir, monkeypatch, tmp_path):
    diff = state_dir / "ref.diff"
    diff.write_text("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n")
    monkeypatch.setattr(libcrs, "apply_patch_build", lambda p: _resp(0, rebuild="7"))
    assert basecheck.build(diff)["status"] == "ready"
    assert "+a" in (state_dir / "base-check" / "reverse.diff").read_text()
    asked = []
    monkeypatch.setattr(basecheck.localrun, "binary", lambda h, rid: asked.append(rid) or tmp_path)
    sig = dict(category="stack-use-after-return",
               top_frame="expand_mmac_params @ /src/nasm/asm/preproc.c:5373")
    for rc, out, want in [
            (0, "", basecheck.INTRODUCED),                 # no crash without the delta
            (77, LEAK, basecheck.INTRODUCED),              # nasm: only a leak there
            (1, UAR.replace(":5373", ":5301"), basecheck.PRE_EXISTING)]:   # same bug, moved
        monkeypatch.setattr(basecheck.localrun, "run",
                            lambda p, h, rid, rc=rc, out=out: _resp(rc, out))
        v, why = basecheck.verdict("pov", "fuzz_nasm", wait_s=0, **sig)
        assert v == want, why
    assert set(asked) == {"7"}

    monkeypatch.setattr(basecheck.localrun, "run", lambda p, h, rid: _resp(None))
    assert basecheck.verdict("pov", "fuzz_nasm", wait_s=0, **sig)[0] == basecheck.UNKNOWN
    monkeypatch.setattr(basecheck.localrun, "binary", lambda h, rid: None)
    assert basecheck.verdict("pov", "fuzz_nasm", wait_s=0, **sig)[0] == basecheck.UNKNOWN


def test_no_verdict_without_a_pre_delta_build(state_dir, monkeypatch):
    diff = state_dir / "ref.diff"
    diff.write_text("--- a/x\n+++ b/x\n")
    monkeypatch.setattr(libcrs, "apply_patch_build", lambda p: _resp(1, "compile error"))
    assert basecheck.build(diff)["status"] == "failed"
    v, why = basecheck.verdict("pov", "fuzz", wait_s=0, category="x", top_frame="f @ a.c:1")
    assert v == basecheck.UNKNOWN and "failed" in why


@dataclass(frozen=True)
class _R:
    status: str = crs.CONFIRMED
    submittable: bool = True
    pov: str = "/work/pov"
    category: str = "stack-use-after-return"
    top_frame: str = "expand_mmac_params @ preproc.c:5373"
    policy_verdict: dict = field(default_factory=lambda: {
        "verdict": crs.REJECT, "reason": policy.DELTA_MISS})


def test_promoter_accepts_only_what_the_delta_introduced(monkeypatch):
    p = promote.Promoter(harness="fuzz", config={}, campaign=None, delta_diff="ref.diff")
    for v, want in [(basecheck.INTRODUCED, crs.ACCEPT), (basecheck.PRE_EXISTING, crs.REJECT),
                    (basecheck.UNKNOWN, crs.REJECT)]:
        monkeypatch.setattr(basecheck, "verdict", lambda pov, h, v=v, **kw: (v, "why"))
        assert p._base_check(_R()).policy_verdict["verdict"] == want
    # only the delta-relevance rejection is reconsidered, and only in delta mode
    monkeypatch.setattr(basecheck, "verdict", lambda pov, h, **kw: pytest.fail("not asked"))
    other = _R(policy_verdict={"verdict": crs.REJECT, "reason": "not memory-safety"})
    assert p._base_check(other) is other
    assert p._base_check(_R(status=crs.NOT_A_CRASH)).policy_verdict["verdict"] == crs.REJECT
    full = promote.Promoter(harness="fuzz", config={}, campaign=None)
    assert full._base_check(_R()).policy_verdict["verdict"] == crs.REJECT


@dataclass(frozen=True)
class _T:
    status: str = crs.CONFIRMED
    submittable: bool = True
    pov: str = ""
    stack_hash: str = "h1"
    category: str = "ILL"
    policy_verdict: dict = field(default_factory=lambda: {
        "verdict": crs.REJECT, "reason": policy.DELTA_MISS + "; also crashes the pre-delta build"})
    sanitizer_excerpt: str = ""

    def as_dict(self):
        return dict(vars(self))


def test_delta_fallback_submits_withheld_sites_only_when_nothing_was_submitted(crc):
    """faad2: the CPV is a planted trap outside the diff that also crashes the
    pre-delta build. With nothing found, submitting it costs nothing."""
    from cc_fuzzer_crc import paths
    work = crc.tmp / "povs"
    work.mkdir()
    big, small, other = (work / "big", work / "small", work / "other")
    big.write_bytes(b"x" * 40)
    small.write_bytes(b"x" * 9)
    other.write_bytes(b"y" * 5)
    state = promote._load_state()
    promote._note_delta_miss(state, _T(pov=str(big)), "ILL@pow2_fix", 40)
    promote._note_delta_miss(state, _T(pov=str(small)), "ILL@pow2_fix", 9)
    promote._note_delta_miss(state, _T(pov=str(other), stack_hash="h2"), "SEGV@x", 5)
    # not withheld for relevance: never a fallback
    promote._note_delta_miss(state, _T(pov=str(other), policy_verdict={
        "verdict": crs.REJECT, "reason": "not memory-safety"}), "LEAK@y", 5)
    assert state["delta_miss"]["ILL@pow2_fix"]["hits"] == 2
    assert state["delta_miss"]["ILL@pow2_fix"]["pov"] == str(small)
    assert "LEAK@y" not in state["delta_miss"]
    promote._save_state(state)

    sent = promote.fallback("fuzz", sites=1)
    assert len(sent) == 1 and Path(sent[0]).read_bytes() == b"x" * 9   # most hits, smallest
    assert promote.fallback("fuzz", sites=1) == []                       # once per run
    assert [p.name for p in paths.POV_OUT.iterdir()] == [Path(sent[0]).name]


def test_delta_fallback_puts_a_write_before_a_more_frequent_read(crc):
    """crs.rank decides first: a withheld write is more likely the planted bug
    than an over-read hit more often."""
    work = crc.tmp / "povs"
    work.mkdir()
    rd, wr = work / "read", work / "write"
    rd.write_bytes(b"r" * 4)
    wr.write_bytes(b"w" * 30)
    state = promote._load_state()
    for _ in range(3):
        promote._note_delta_miss(state, _T(pov=str(rd), stack_hash="hr", category="heap-buffer-overflow",
                                           sanitizer_excerpt="READ of size 1 at 0x1 thread T0"),
                                 "read@a", 4)
    promote._note_delta_miss(state, _T(pov=str(wr), stack_hash="hw", category="heap-buffer-overflow",
                                       sanitizer_excerpt="WRITE of size 8 at 0x1 thread T0"),
                             "write@b", 30)
    promote._save_state(state)
    sent = promote.fallback("fuzz", sites=1)
    assert len(sent) == 1 and Path(sent[0]).read_bytes() == b"w" * 30


def test_no_delta_fallback_once_something_was_submitted(crc):
    pov = crc.tmp / "p"
    pov.write_bytes(b"x")
    state = promote._load_state()
    promote._note_delta_miss(state, _T(pov=str(pov)), "ILL@pow2_fix", 1)
    state["seen"]["in-diff-hash"] = 1          # an in-diff PoV went in earlier
    promote._save_state(state)
    assert promote.fallback("fuzz") == []


def test_a_failed_pre_delta_build_is_retried(state_dir, monkeypatch):
    """The rebuild fetches the project's dependencies in a fresh container; a
    download that fails once (GitHub) must not disable the check for the run."""
    diff = state_dir / "ref.diff"
    diff.write_text("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n")
    results = [_resp(1, "ERROR: Error downloading rules_fuzzing-0.4.1.zip"),
               _resp(1, "ERROR: Error downloading rules_fuzzing-0.4.1.zip"),
               _resp(0, rebuild="3")]
    monkeypatch.setattr(libcrs, "apply_patch_build", lambda p: results.pop(0))
    slept = []
    monkeypatch.setattr(basecheck.time, "sleep", slept.append)
    doc = basecheck.build(diff)
    assert doc["status"] == "ready" and doc["rebuild_id"] == "3" and doc["attempts"] == 3
    assert slept == [basecheck.RETRY_S, 2 * basecheck.RETRY_S]
    # all attempts failing: the state says why, from the build's own error line
    results[:] = [_resp(1, "Applying patch\nERROR: no such package '@@rules_fuzzing'")] * 3
    doc = basecheck.build(diff)
    assert doc["status"] == "failed" and "rules_fuzzing" in doc["reason"]

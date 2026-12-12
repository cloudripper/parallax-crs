"""run-pov's retcode alone is not a verdict (OSS-CRS fork 8eefe84, libCRS/local.py):
libCRS writes retcode 1 when the runner is unavailable or the harness is
unknown, and libFuzzer's -timeout=25 exits non-zero before the sidecar's 124."""
from __future__ import annotations

import pytest

ASAN = ("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
        "    #0 0x1 in parse_buffer_section /src/mock-c/mock.c:22:3\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/mock-c/mock.c:22:3 in parse_buffer_section\n")


def _r(rc, stderr="", stdout="", error=""):
    from pathlib import Path
    from cc_fuzzer_crc import libcrs
    return libcrs.Response(rc, stdout, stderr, Path("/tmp"), error=error)


@pytest.mark.parametrize("rc,stderr,stdout,want", [
    (1, ASAN, "", "crash"),
    (1, "", ASAN, "crash"),                                   # report on stdout
    (0, "", "", "no-crash"),
    (124, "", "", "hang"),
    (1, "==7== ERROR: libFuzzer: timeout after 25 seconds\n", "", "hang"),
    # leak-only is no crash for the scorer (-detect_leaks=0, _is_leak_only_exit)
    (1, "==1==ERROR: LeakSanitizer: detected memory leaks\nSUMMARY: AddressSanitizer: 8 byte(s) leaked\n",
     "", "no-crash"),
    (1, ASAN + "==1==ERROR: LeakSanitizer: detected memory leaks\n", "", "crash"),
    (1, "Runner unavailable\n", "", "unknown"),
    (1, "urllib.error.HTTPError: HTTP Error 404: Not Found\n", "", "unknown"),
    (1, "", "", "unknown"),                                   # no logs at all
    (None, "", "", "unknown"),
])
def test_pov_outcome(rc, stderr, stdout, want):
    from cc_fuzzer_crc import libcrs
    assert libcrs.pov_outcome(_r(rc, stderr, stdout))[0] == want


@pytest.mark.parametrize("rc,stderr,status", [
    (1, ASAN, "confirmed"), (0, "", "rejected"),
    (1, "Runner unavailable\n", "inconclusive"),
    (1, "HTTP Error 404: Not Found\n", "inconclusive"),
    (1, "ERROR: libFuzzer: timeout after 25 seconds\n", "inconclusive")])
def test_oracle_confirms_only_a_crash_report(tmp_path, monkeypatch, rc, stderr, status):
    from cc_fuzzer_crc import libcrs, oracle
    monkeypatch.setattr(libcrs, "run_pov", lambda *a, **k: _r(rc, stderr))
    pov = tmp_path / "p"
    pov.write_bytes(b"x")
    assert oracle.verdict({"reproducer": str(pov), "harness": "h"})["status"] == status


def test_patch_runner_gives_no_answer_when_the_pov_did_not_run(tmp_path, monkeypatch):
    from cc_fuzzer_crc import libcrs, paths, runners
    monkeypatch.setattr(paths, "RESPONSES", tmp_path / "resp")
    monkeypatch.setattr(libcrs, "run_pov", lambda *a, **k: _r(1, "Runner unavailable\n"))
    pov = tmp_path / "p"
    pov.write_bytes(b"x")
    rc, line = runners.pov(str(pov), "h", "rid1")
    assert rc == 1 and not line.startswith("{")              # not a pov-run/v1 answer
    assert not list((tmp_path / "resp" / "pov-cache").iterdir())   # and not cached


def test_apply_patch_build_names_the_builder(monkeypatch, tmp_path):
    """A CRS with several target builders must name one, or the rebuild
    keeps no harness binaries (the finder's run-pov --rebuild-id then 404s)."""
    from cc_fuzzer_crc import libcrs
    calls = []
    monkeypatch.setattr(libcrs, "_call", lambda kind, arg, extra, key, timeout: calls.append(extra))
    patch = tmp_path / "p.diff"
    patch.write_text("--- a/x\n+++ b/x\n")
    monkeypatch.delenv(libcrs.BUILDER_ENV, raising=False)
    libcrs.apply_patch_build(patch)
    monkeypatch.setenv(libcrs.BUILDER_ENV, "build")
    libcrs.apply_patch_build(patch)
    libcrs.apply_patch_build(patch, builder="debug-build")
    assert calls == [[], ["--builder-name", "build"], ["--builder-name", "debug-build"]]


NO_DEVNULL = ("+ run_fuzzer fuzz_nasm /tmp/x.pov\n"
              "bash: /dev/null: No such file or directory\n")


@pytest.mark.parametrize("local,status", [
    ([(1, ASAN)] * 3, "confirmed"),                  # crashes on every local replay
    ([(1, ASAN), (0, ""), (1, ASAN)], "inconclusive"),
    ([(0, "")] * 3, "inconclusive")])
def test_oracle_replays_locally_when_the_runner_lost_dev_null(tmp_path, monkeypatch, local,
                                                              status):
    """nasm deletes /dev/null in the runner sidecar too; run-pov then never
    runs. The same fuzzing binary is replayed here (where /dev/null is kept)."""
    from cc_fuzzer_crc import libcrs, localrun, oracle
    monkeypatch.setattr(libcrs, "run_pov", lambda *a, **k: _r(1, NO_DEVNULL))
    runs = iter(local)
    monkeypatch.setattr(localrun, "run", lambda pov, h, rid="": _r(*next(runs)))
    pov = tmp_path / "p"
    pov.write_bytes(b"x")
    v = oracle.verdict({"reproducer": str(pov), "harness": "fuzz_nasm"})
    assert v["status"] == status, v
    if status == "confirmed":
        assert "lost /dev/null" in v["reason"]


def test_lost_devnull_is_only_the_runner_failing_before_the_harness():
    from cc_fuzzer_crc import localrun
    assert localrun.lost_devnull(_r(1, NO_DEVNULL))
    assert not localrun.lost_devnull(_r(1, NO_DEVNULL + ASAN))     # it ran and crashed
    assert not localrun.lost_devnull(_r(0, NO_DEVNULL))
    assert not localrun.lost_devnull(_r(1, "Runner unavailable\n"))


def test_local_run_mirrors_the_sidecar(tmp_path, monkeypatch):
    """Same flags as run_fuzzer (leaks off: nasm leaks on every error), and a
    result run-pov's own classification reads."""
    from cc_fuzzer_crc import devnull, libcrs, localrun, paths
    monkeypatch.setattr(paths, "OUT", tmp_path)
    monkeypatch.setattr(devnull, "restore", lambda *a: False)
    b = tmp_path / "fuzz_nasm"
    b.write_text("#!/bin/sh\necho \"$@\" >&2\n"
                 "echo '==1==ERROR: AddressSanitizer: stack-use-after-return' >&2\nexit 1\n")
    b.chmod(0o755)
    pov = tmp_path / "p"
    pov.write_bytes(b"x")
    r = localrun.run(str(pov), "fuzz_nasm")
    assert "-rss_limit_mb=2560 -timeout=25" in r.output and "-detect_leaks=0" in r.output
    assert libcrs.pov_outcome(r)[0] == libcrs.CRASH
    assert localrun.run(str(pov), "missing").retcode is None


def test_patch_runner_replays_locally_when_the_runner_lost_dev_null(tmp_path, monkeypatch):
    """The patcher's after-checks and neighbour variants: one non-crashing nasm
    input deletes the sidecar's /dev/null and every later check fails."""
    import json
    from cc_fuzzer_crc import libcrs, localrun, paths, runners
    monkeypatch.setattr(paths, "RESPONSES", tmp_path)
    monkeypatch.setattr(libcrs, "run_pov", lambda *a, **k: _r(1, NO_DEVNULL))
    asked = []
    monkeypatch.setattr(localrun, "run", lambda pov, h, rid="": asked.append(rid) or _r(0))
    pov = tmp_path / "p"
    pov.write_bytes(b"x")
    rc, line = runners.pov(str(pov), "fuzz_nasm", "3")
    doc = json.loads(line)
    assert rc == 0 and doc["crashed"] is False and asked == ["3"]
    assert "local replay (runner lost /dev/null)" in doc["reason"]


def test_a_harness_name_the_sidecar_rejects_is_replayed_locally(tmp_path, monkeypatch):
    """dav1d's harness is `dav1d_fuzzer_mt@NO_OOM`: the runner sidecar answers
    run-pov with HTTP 400 for it, so every PoV would be inconclusive. The oracle and
    patch validation replay the same build locally instead."""
    import json
    from pathlib import Path
    from cc_fuzzer_crc import libcrs, localrun, oracle, paths, runners
    assert libcrs.sidecar_runs("magic_fuzzer_loaddb") and not libcrs.sidecar_runs("dav1d_fuzzer_mt@NO_OOM")
    def no_run_pov(*a, **k):
        raise AssertionError("run-pov must not be called for a name the sidecar rejects")
    monkeypatch.setattr(libcrs, "run_pov", no_run_pov)
    ubsan = "x.c:1:1: runtime error: signed integer overflow\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior x.c:1:1\n"
    monkeypatch.setattr(localrun, "run", lambda pov, h, rid="", **k: libcrs.Response(1, "", ubsan, Path(tmp_path)))
    v = oracle.verdict({"reproducer": "p", "harness": "dav1d_fuzzer_mt@NO_OOM"})
    assert v["status"] == "confirmed" and "does not accept the harness name" in v["reason"], v
    monkeypatch.setattr(localrun, "run", lambda pov, h, rid="", **k: libcrs.Response(0, "", "", Path(tmp_path)))
    assert oracle.verdict({"reproducer": "p", "harness": "dav1d_fuzzer_mt@NO_OOM"})["status"] == "inconclusive"
    # patch validation
    monkeypatch.setattr(paths, "RESPONSES", tmp_path / "responses")
    pov = tmp_path / "pov"
    pov.write_bytes(b"x")
    monkeypatch.setattr(localrun, "run", lambda pov, h, rid="", **k: libcrs.Response(1, "", ubsan, Path(tmp_path)))
    rc, line = runners.pov(str(pov), "dav1d_fuzzer_mt@NO_OOM", "7")
    doc = json.loads(line)
    assert rc == 0 and doc["crashed"] is True and "sidecar rejects the harness name" in doc["reason"]

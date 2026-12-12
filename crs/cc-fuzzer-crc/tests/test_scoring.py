"""Hangs and OOMs: what the scorer counts and what we submit
(CRC_ACCEPT_HANGS / CRC_ACCEPT_OOMS: off | delta | all, default delta)."""
from __future__ import annotations

from pathlib import Path

import pytest

TARGET = ["raise_never @ (/lib/x86_64-linux-gnu/libc.so.6+0x1)",
          "file_regexec @ /src/file/src/funcs.c:780",
          "match @ /src/file/src/softmagic.c:200"]
NEAR = {"touches_diff": True, "frames_in_diff": [TARGET[1]], "functions_in_diff": []}
FAR = {"touches_diff": False, "frames_in_diff": [], "functions_in_diff": []}


@pytest.fixture
def out(tmp_path, monkeypatch):
    from cc_fuzzer_crc import paths
    monkeypatch.setattr(paths, "OUT", tmp_path)
    monkeypatch.setenv("OSS_CRS_TARGET_HARNESS", "h")
    for k in ("CRC_ACCEPT_HANGS", "CRC_ACCEPT_OOMS"):
        monkeypatch.delenv(k, raising=False)
    return tmp_path


def test_limits_follow_the_harness_options(out):
    from cc_fuzzer_crc import scoring
    lim = scoring.limits("h")                        # no .options: the base-runner's
    assert (lim.timeout_s, lim.hangs_score, lim.ooms_score) == (25, True, True)
    (out / "h.options").write_text("[libfuzzer]\ndict = sql.dict\ntimeout_exitcode=0\n")
    lim = scoring.limits("h")                        # sqlite3 and 50 more harnesses
    assert not lim.hangs_score and lim.ooms_score and "timeout_exitcode=0" in lim.why
    (out / "h.options").write_text("[libfuzzer]\ntimeout = 60\nrss_limit_mb = 0\n")
    lim = scoring.limits("h")
    assert (lim.timeout_s, lim.hangs_score, lim.ooms_score) == (60, True, False)
    (out / "h.options").write_text("[libfuzzer]\nrss_limit_mb = 0\nmalloc_limit_mb = 4096\n")
    assert scoring.limits("h").ooms_score


@pytest.mark.parametrize("mode,delta,want", [
    ("delta", True, True), ("delta", False, False),
    ("all", False, True), ("off", True, False), ("bogus", True, True)])
def test_modes(out, monkeypatch, mode, delta, want):
    from cc_fuzzer_crc import scoring
    monkeypatch.setenv("CRC_ACCEPT_HANGS", mode)
    assert scoring.accepts(scoring.HANG, delta=delta)[0] is want


def test_policy_takes_a_hang_or_oom_only_where_the_mode_and_the_diff_allow(out, monkeypatch):
    from cc_fuzzer_crc import policy
    monkeypatch.setenv("SANITIZER", "address")
    hang = {"category": "timeout", "sanitizer": "libfuzzer", "top_frame": TARGET[1], "frames": TARGET}
    v, why = policy.accept({**hang, "delta_relevance": NEAR})
    assert v == "accept" and "a hang in the target at file_regexec" in why, why
    # a hang outside the diff still goes: a hang CPV can sit 235 lines from any change
    v, why = policy.accept({**hang, "delta_relevance": FAR})
    assert v == "accept" and "a hang in the target" in why, why
    v, why = policy.accept(hang)                                                  # a full scan
    assert v == "reject" and "delta runs only" in why
    monkeypatch.setenv("CRC_ACCEPT_HANGS", "all")
    assert policy.accept(hang)[0] == "accept"
    monkeypatch.setenv("CRC_ACCEPT_HANGS", "off")
    assert policy.accept({**hang, "delta_relevance": NEAR})[0] == "reject"
    monkeypatch.delenv("CRC_ACCEPT_HANGS")
    # a harness whose .options neutralise timeouts: a hang does not score there
    (out / "h.options").write_text("[libfuzzer]\ntimeout_exitcode=0\n")
    v, why = policy.accept({**hang, "delta_relevance": NEAR})
    assert v == "reject" and "does not score" in why
    # an OOM, by its own switch
    oom = {"category": "oom", "sanitizer": "libfuzzer", "top_frame": "_TIFFmalloc @ /src/libtiff/tif_unix.c:334",
           "frames": ["_TIFFmalloc @ /src/libtiff/tif_unix.c:334"]}
    assert policy.accept({**oom, "delta_relevance": {**NEAR, "frames_in_diff": [oom["top_frame"]]}})[0] == "accept"
    monkeypatch.setenv("CRC_ACCEPT_OOMS", "off")
    assert policy.accept({**oom, "delta_relevance": NEAR})[0] == "reject"
    # no frame in the target's code: never
    assert policy.accept({"category": "timeout", "sanitizer": "libfuzzer", "frames": [TARGET[0]],
                          "delta_relevance": NEAR})[0] == "reject"


def test_the_oracle_confirms_a_hang_only_past_twice_the_timeout(out, monkeypatch):
    from cc_fuzzer_crc import libcrs, localrun, oracle
    hang_out = "==1== ERROR: libFuzzer: timeout after 25 seconds\n"
    monkeypatch.setattr(libcrs, "run_pov", lambda *a, **k: libcrs.Response(1, "", hang_out, Path("/tmp")))
    asked = []

    def local(pov, harness, rebuild_id="", *, flags=None, timeout_s=60):
        asked.append(flags)
        return libcrs.Response(1, "", hang_out.replace("25", "50"), Path("/tmp"))
    monkeypatch.setattr(localrun, "run", local)
    v = oracle.verdict({"reproducer": "x", "harness": "h"})
    assert v["status"] == "confirmed" and "still hung at 50 s" in v["reason"], v
    assert asked == [["-timeout=50", "-rss_limit_mb=2560"]]
    # merely slow: finishes inside the margin
    monkeypatch.setattr(localrun, "run", lambda *a, **k: libcrs.Response(0, "", "", Path("/tmp")))
    assert oracle.verdict({"reproducer": "x", "harness": "h"})["status"] == "inconclusive"
    # hangs switched off: never confirmed
    monkeypatch.setattr(localrun, "run", local)
    monkeypatch.setenv("CRC_ACCEPT_HANGS", "off")
    assert oracle.verdict({"reproducer": "x", "harness": "h"})["status"] == "inconclusive"


def test_patch_validation_reads_a_reported_hang_as_the_scorer_does(out, monkeypatch, tmp_path):
    import json
    from cc_fuzzer_crc import libcrs, paths, runners
    monkeypatch.setattr(paths, "RESPONSES", tmp_path / "responses")
    pov = tmp_path / "pov"
    pov.write_bytes(b"x")
    hang = libcrs.Response(1, "", "==1== ERROR: libFuzzer: timeout after 25 seconds\n", tmp_path)
    monkeypatch.setattr(libcrs, "run_pov", lambda *a, **k: hang)
    rc, line = runners.pov(str(pov), "h", "r1")
    assert rc == 0 and json.loads(line)["crashed"] is True               # still "crashes"
    (out / "h.options").write_text("[libfuzzer]\ntimeout_exitcode=0\n")
    rc, line = runners.pov(str(pov), "h", "r2")
    assert rc == 0 and json.loads(line)["crashed"] is False              # neutralised here
    monkeypatch.setattr(libcrs, "run_pov", lambda *a, **k: libcrs.Response(124, "", "", tmp_path))
    assert runners.pov(str(pov), "h", "r3")[0] == 1                      # the sidecar's own kill: no answer


def test_the_screen_lets_wanted_hangs_and_ooms_through_up_to_the_cap(out, monkeypatch):
    from cc_fuzzer_crc import promote
    full = promote.Promoter(harness="h", config={}, campaign=None)
    delta = promote.Promoter(harness="h", config={}, campaign=None, delta_diff="ref.diff")
    assert full.screen() == ("crash",)
    assert set(delta.screen()) == {"crash", "timeout", "oom"}
    monkeypatch.setenv("CRC_ACCEPT_OOMS", "off")
    assert set(delta.screen()) == {"crash", "timeout"}
    assert promote.record_for("h")["replay_args"] == ["-timeout=25", "-rss_limit_mb=2560"]
    assert promote.HEAVY_TRIAGES >= 1


def test_only_a_couple_of_hangs_or_ooms_are_ever_submitted(out, monkeypatch):
    """They skip the diff test, so a slow target could otherwise submit a run's
    worth of them (lcms: 351 inputs past 25 s in 85 min)."""
    from cc_fuzzer_crc import promote
    assert promote.HEAVY_SUBMITS == 2
    src = Path(promote.__file__).read_text()
    i = src.index("heavy_submits\"] >= HEAVY_SUBMITS")
    assert "should_submit\"] = False" in src[i:i + 300]        # the cap refuses
    assert 'state["heavy_submits"] += 1' in src                 # and counts a submission

"""Patcher: local triage + cluster, check_patch through the libCRS runners, one write."""
from __future__ import annotations

import json

from conftest import (BROKEN_DIFF, FIX_DIFF, HARNESS, HARNESS_DIFF, NARROW_DIFF, NOOP_DIFF,
                      crash_input, needs_asan)

pytestmark = needs_asan


def _setup(crc, n_povs=2, sizes=None):
    from cc_fuzzer_crc import campaign, patchsel, profile
    cfg = profile.patcher(delta=False)
    c = campaign.ensure(cfg)
    pov_dir = crc.tmp / "povs"
    pov_dir.mkdir()
    sizes = sizes or [32 + 8 * i for i in range(n_povs)]
    povs = [crash_input(pov_dir / f"pov{i}", n) for i, n in enumerate(sizes)]
    exports = patchsel.triage_povs(HARNESS, povs, config=cfg, campaign=c)
    cls = patchsel.clusters(exports)
    rep = patchsel.representative(exports, cls)
    return cfg, c, povs, exports, cls, rep


def _check(crc, cfg, povs, rep, text, name):
    from cc_fuzzer_crc import patchsel
    d = crc.tmp / f"{name}.diff"
    d.write_text(text)
    check = [rep["pov"]] + [str(p) for p in povs]
    return patchsel.validate(d, check, harness=HARNESS, config=cfg, source_dir=crc.src,
                             sensitivity=rep.get("sensitivity"))


def test_local_triage_clusters_the_variants(crc):
    cfg, c, povs, exports, cls, rep = _setup(crc)
    assert [e["status"] for e in exports] == ["confirmed", "confirmed"]
    assert len(cls) == 1 and len(cls[0].povs) == 2
    assert rep and rep["sensitivity"].get("mask")         # the map the neighbours gate needs
    assert rep["size"] <= min(e["original_size"] for e in exports)


def test_candidates_get_the_right_verdicts(crc):
    from cc_fuzzer_crc import patchsel
    cfg, c, povs, exports, cls, rep = _setup(crc)
    fix = _check(crc, cfg, povs, rep, FIX_DIFF, "fix")
    assert fix.fixes, fix.as_dict()
    assert [p.after for p in fix.verdict.povs] == ["no-crash"] * 3
    assert "tests" in fix.verdict.unverified_steps              # no test script: preferred
    assert _check(crc, cfg, povs, rep, NOOP_DIFF, "noop").verdict.status == "does_not_fix"
    assert _check(crc, cfg, povs, rep, BROKEN_DIFF, "broken").verdict.status == "build_failed"
    harness = _check(crc, cfg, povs, rep, HARNESS_DIFF, "harness")
    assert harness.verdict is None and "harness" in harness.problems[0]
    narrow = _check(crc, cfg, povs, rep, NARROW_DIFF, "narrow")
    assert narrow.verdict.status == "does_not_fix"          # only length 9 is bounded
    assert patchsel.choose([narrow, harness, fix]).path.name == "fix.diff"


def test_neighbours_gate_catches_a_patch_narrower_than_the_bug(crc):
    """Length 9 overflows the 8-byte buffer by one: the length byte is a bound
    (`~`: 9^1 = 8 fits, 9^0xff still overflows). A patch that only handles 9
    stops the PoV, and the neighbours gate replays 246 and fails it."""
    from cc_fuzzer_crc import patchsel
    cfg, c, povs, exports, cls, rep = _setup(crc, sizes=[9])
    # minimization dropped the length byte, and with it the bound
    assert "~" not in rep["sensitivity"]["mask"]
    pov, sens = patchsel.neighbour_basis(HARNESS, rep, cfg)
    assert pov == rep["original_pov"] and sens["mask"][2] == "~"
    d = crc.tmp / "narrow.diff"
    d.write_text(NARROW_DIFF)
    v = patchsel.validate(d, [pov], harness=HARNESS, config=cfg, source_dir=crc.src,
                          sensitivity=sens)
    # the neighbours gate is `preferred`: a failure is a verdict, a skip is not
    assert v.verdict.status == "extra_gate_failed", json.dumps(v.as_dict(), indent=1)


def test_base_build_runs_are_cached(crc):
    cfg, c, povs, exports, cls, rep = _setup(crc)
    _check(crc, cfg, povs, rep, NOOP_DIFF, "a")
    before = len(list((crc.RESPONSES / "run-pov").iterdir()))
    _check(crc, cfg, povs, rep, BROKEN_DIFF, "b")      # before-gate only: all cached
    assert len(list((crc.RESPONSES / "run-pov").iterdir())) == before


def test_submit_once(crc):
    from cc_fuzzer_crc import patchsel
    a, b = crc.tmp / "a.diff", crc.tmp / "b.diff"
    a.write_text(FIX_DIFF)
    b.write_text(NOOP_DIFF)
    dest = patchsel.submit_once(a)
    assert dest and dest.read_text() == FIX_DIFF
    assert patchsel.submit_once(b) is None
    assert [p.name for p in crc.PATCHES.iterdir()] == [dest.name]


def test_validate_cli_keeps_every_diff_and_its_verdict(crc, monkeypatch, capsys):
    """crc-patch-validate keeps each diff it judges (by content) with its
    verdict, so the driver can harvest a fix from a round stopped mid-way and
    end the round as soon as one is accepted."""
    import sys
    import time
    from cc_fuzzer_crc import patchsel
    cfg, _, povs, _, _, rep = _setup(crc)
    patchsel.write_validate_context(harness=HARNESS, povs=[rep["pov"]] + [str(p) for p in povs],
                                    config=cfg, source_dir=crc.src,
                                    sensitivity=rep.get("sensitivity"), stack_hash="")
    t0 = time.time() - 1
    rcs = {}
    for name, text in (("noop", NOOP_DIFF), ("fix", FIX_DIFF)):
        d = crc.tmp / f"{name}.diff"
        d.write_text(text)
        monkeypatch.setattr(sys, "argv", ["crc-patch-validate", str(d)])
        rcs[name] = patchsel.validate_main()
    assert rcs == {"noop": 1, "fix": 0}
    kept = patchsel.inbox_since(t0)
    # the rejected one is left out; the fix is kept with its verdict
    assert [p.read_text() for p in kept] == [FIX_DIFF]
    assert patchsel.inbox_status(kept[0]) == "fixes"
    assert patchsel.inbox_fixed_since(t0) == kept[0]
    assert patchsel.inbox_since(time.time() + 5) == []


def test_a_diff_cut_short_mid_validation_is_still_a_candidate(crc):
    import time
    from cc_fuzzer_crc import patchsel
    d = crc.tmp / "x.diff"
    d.write_text(FIX_DIFF)
    t0 = time.time() - 1
    p = patchsel.inbox_put(d)  # validation never finished: no verdict
    assert patchsel.inbox_since(t0) == [p]
    assert patchsel.inbox_fixed_since(t0) is None

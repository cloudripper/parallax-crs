"""Finder: candidate -> triage (oracle = fake libCRS run-pov) -> /artifacts/povs."""
from __future__ import annotations

import json

from conftest import FIX_DIFF, HARNESS, crash_input, needs_asan

pytestmark = needs_asan


def _promoter(crc, *, delta_diff=None, config=None):
    from cc_fuzzer_crc import campaign, profile, promote
    cfg = config or profile.finder(delta=bool(delta_diff))
    c = campaign.ensure(cfg)
    return promote.Promoter(harness=HARNESS, config=cfg, campaign=c, delta_diff=delta_diff), c


def test_true_crash_is_minimized_confirmed_and_promoted(crc):
    p, _ = _promoter(crc)
    crc.POV_CANDIDATES.mkdir(parents=True)
    s = p.process(crash_input(crc.POV_CANDIDATES / "crash-1"))
    assert s["status"] == "confirmed" and s["should_submit"], s
    out = list(crc.POV_OUT.iterdir())
    assert len(out) == 1 and out[0].name.startswith(f"{HARNESS}-{s['stack_hash']}-1")
    export = json.loads(open(s["export"]).read())
    assert export["evidence_source"] == "oracle" and export["evidence_grade"] == "strong"
    assert export["size"] < export["original_size"]                # the minimized PoV
    assert out[0].read_bytes() == open(export["pov"], "rb").read()
    # the oracle's libCRS response dir is kept
    assert list((crc.RESPONSES / "run-pov").iterdir())


def test_same_input_twice_is_cached_and_the_stack_cap_holds(crc):
    p, _ = _promoter(crc)
    crc.POV_CANDIDATES.mkdir(parents=True)
    a = p.process(crash_input(crc.POV_CANDIDATES / "a", 32))
    assert p.process(crc.POV_CANDIDATES / "a").get("cached")
    b = p.process(crash_input(crc.POV_CANDIDATES / "b", 40))
    c = p.process(crash_input(crc.POV_CANDIDATES / "c", 48))
    assert a["should_submit"]
    assert a["stack_hash"] == b["stack_hash"] == c["stack_hash"]
    # b and c minimize to the same size as a at the same site: not smaller, not submitted
    for x in (b, c):
        assert not x.get("should_submit"), x
        assert "only a smaller" in (x.get("policy") or x.get("reason") or ""), x
    assert len(list(crc.POV_OUT.iterdir())) == 1


def test_a_smaller_input_at_a_known_site_is_still_submitted(crc):
    """CRC wants the smallest input for a bug: a known site takes another PoV
    only when it is smaller than every one before it."""
    from cc_fuzzer_crc import paths, promote
    p, _ = _promoter(crc)
    crc.POV_CANDIDATES.mkdir(parents=True)
    a = p.process(crash_input(crc.POV_CANDIDATES / "a", 32))
    assert a["should_submit"]
    st = paths.crc_dir() / promote.STATE_FILE
    doc = json.loads(st.read_text())
    (key, size), = doc["site_best"].items()
    doc["site_best"][key] = size + 50          # pretend the first PoV was larger
    st.write_text(json.dumps(doc))
    b = p.process(crash_input(crc.POV_CANDIDATES / "b", 40))
    assert b["should_submit"] and b.get("promoted"), b
    assert promote.known_bugs()[0]["smallest"] == size
    assert len(list(crc.POV_OUT.iterdir())) == 2


def test_non_crash_is_not_promoted(crc):
    p, _ = _promoter(crc)
    crc.POV_CANDIDATES.mkdir(parents=True)
    f = crc.POV_CANDIDATES / "benign"
    f.write_bytes(b"PX\x04AAAAAAAA")
    s = p.process(f)
    assert s["status"] == "not_a_crash" and not s["should_submit"]
    assert not crc.POV_OUT.exists() or not list(crc.POV_OUT.iterdir())


def _count_replays(monkeypatch):
    from cc_fuzzer_core.crash import replay
    runs, real = [], replay.run_once
    def counted(binary, reproducer, **kw):
        runs.append(binary)
        return real(binary, reproducer, **kw)
    monkeypatch.setattr(replay, "run_once", counted)
    return runs


def test_an_exit_or_a_leak_is_screened_after_one_run(crc, monkeypatch):
    """libFuzzer saves both as crash-*; neither can score, so neither is triaged."""
    p, _ = _promoter(crc)
    crc.POV_CANDIDATES.mkdir(parents=True)
    runs = _count_replays(monkeypatch)
    for name, data, status, cause in (("crash-exit", b"EXIT", "not_a_crash", "exit"),
                                      ("crash-leak", b"LKxx", "rejected", "leak")):
        f = crc.POV_CANDIDATES / name
        f.write_bytes(data)
        del runs[:]
        s = p.process(f)
        assert (s["status"], s["cause"], s["should_submit"]) == (status, cause, False), s
        assert s["reason"].startswith("screened:"), s
        assert len(runs) == 1, runs
        assert p.process(f).get("cached")
    assert not crc.POV_OUT.exists() or not list(crc.POV_OUT.iterdir())


def test_a_non_crash_costs_one_run_per_build(crc, monkeypatch):
    p, _ = _promoter(crc)
    crc.POV_CANDIDATES.mkdir(parents=True)
    f = crc.POV_CANDIDATES / "benign"
    f.write_bytes(b"PX\x04AAAAAAAA")
    runs = _count_replays(monkeypatch)
    s = p.process(f)
    assert (s["status"], s["cause"]) == ("not_a_crash", "none"), s
    assert len(runs) <= 2, runs        # the quick (debug) replay + one on the fuzzing build


def test_oracle_rejection_blocks_promotion(crc, monkeypatch):
    """The local replay crashes but the scorer's run-pov does not: never submit."""
    from cc_fuzzer_crc import libcrs
    real = libcrs.run_pov

    def no_crash(pov, harness, rebuild_id="", *, timeout=300):
        r = real(pov, harness, rebuild_id, timeout=timeout)
        (r.directory / "retcode").write_text("0")
        return libcrs.Response(0, "", "", r.directory)
    monkeypatch.setattr(libcrs, "run_pov", no_crash)
    # the oracle runs as a subprocess; make it see the stub too
    stub = crc.tmp / "libcrs-no-crash"
    stub.write_text("#!/bin/sh\nmkdir -p \"$3\"; echo 0 > \"$3/retcode\"; : > \"$3/stderr.log\"; "
                    ": > \"$3/stdout.log\"\n")
    stub.chmod(0o755)
    monkeypatch.setenv("CRC_LIBCRS", str(stub))
    p, _ = _promoter(crc)
    crc.POV_CANDIDATES.mkdir(parents=True)
    s = p.process(crash_input(crc.POV_CANDIDATES / "x"))
    assert s["status"] == "rejected" and not s["should_submit"]


def test_delta_policy_uses_the_diff(crc, tmp_path):
    crc.POV_CANDIDATES.mkdir(parents=True)
    near = tmp_path / "near.diff"
    near.write_text(FIX_DIFF.replace("target.c", str(crc.src / "target.c").lstrip("/")))
    p, _ = _promoter(crc, delta_diff=near)
    s = p.process(crash_input(crc.POV_CANDIDATES / "in-diff"))
    assert s["should_submit"], s

    far = tmp_path / "far.diff"
    far.write_text(FIX_DIFF.replace("target.c", "other/unrelated.c")
                   .replace("static int parse", "static int other"))
    from cc_fuzzer_crc import paths, promote
    (paths.crc_dir() / promote.STATE_FILE).unlink()
    p2, _ = _promoter(crc, delta_diff=far)
    s2 = p2.process(crash_input(crc.POV_CANDIDATES / "far", 40))
    assert s2["status"] == "confirmed" and not s2["should_submit"]
    assert "diff" in s2["policy"]
    # once the stack has used its triage attempts, a skip says it was never
    # submitted and why, rather than calling it a bug that is done
    for i in range(promote.MAX_ATTEMPTS_PER_STACK):
        p2.process(crash_input(crc.POV_CANDIDATES / f"far{i}", 48 + 8 * i))
    s3 = p2.process(crash_input(crc.POV_CANDIDATES / "far-last", 96))
    assert s3["status"] == "skipped" and "never qualified" in s3["reason"], s3
    assert "diff" in s3["reason"] and "done" not in s3["reason"]


def test_promote_cli_reports_a_verdict(crc, monkeypatch):
    from cc_fuzzer_crc import campaign, profile, promote
    campaign.ensure(profile.finder(delta=False))
    crc.POV_CANDIDATES.mkdir(parents=True)
    f = crash_input(crc.POV_CANDIDATES / "cli")
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = promote.main([str(f), "--harness", HARNESS])
    line = json.loads(buf.getvalue().strip().splitlines()[-1])
    assert rc == 0 and line["should_submit"] and line["promoted"]


def test_known_bugs_lists_each_crash_site_once(crc, capsys):
    from cc_fuzzer_crc import promote
    p, _ = _promoter(crc)
    assert promote.known_main([]) == 0
    assert capsys.readouterr().out.strip() == "no bugs submitted yet"
    crc.POV_CANDIDATES.mkdir(parents=True)
    a = p.process(crash_input(crc.POV_CANDIDATES / "a", 32))
    p.process(crash_input(crc.POV_CANDIDATES / "b", 40))
    bugs = promote.known_bugs()
    assert len(bugs) == 1 and bugs[0]["submitted"] == 1
    assert bugs[0]["site"] == promote.site_key(a["category"], a["top_frame"])
    assert bugs[0]["stack_hashes"] == [a["stack_hash"]]
    promote.known_main([])
    out = capsys.readouterr().out
    assert a["top_frame"] in out and "smallest PoV" in out and "smaller" in out

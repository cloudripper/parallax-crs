"""The patcher's host runners for crs.check_patch (cc-fuzzer EMBEDDING §4).

    crc-patch-build <patch>                  step-result/v1, value = rebuild_id
    crc-patch-pov <pov> <harness> [<build>]  pov-run/v1 on the base or a rebuild
    crc-patch-test <patch>                   step-result/v1, ran:false without tests

The patched build exists only in the libCRS sidecar, so `after` and the
neighbours gate replay through `run-pov --rebuild-id`. rebuild ids are
content-addressed, so a (pov, harness, build) answer is cached: the base-build
`before` runs once per PoV however many candidates are validated.

libCRS failing (no retcode) is reported as "did not run", which a `required`
step turns into `inconclusive`, never into a verdict about the patch.
"""
from __future__ import annotations

import json
import re
import sys

from cc_fuzzer_crc import libcrs, localrun, paths, scoring

OUTPUT_MAX = 20000
# what libCRS apply-patch-test prints when the project has no test script
# (it exits 0 by contract, so the text is the only difference)
_NO_TESTS = re.compile(r"no test(s| script)|test\.sh (not found|missing|does not exist)|"
                       r"skipp(ed|ing) test", re.I)


def _step(ok: bool, *, ran: bool = True, reason: str = "", value: str = "") -> str:
    d = {"schema": "step-result/v1", "ok": ok, "ran": ran}
    if reason:
        d["reason"] = reason[:500]
    if value:
        d["value"] = value
    return json.dumps(d)


def _tail(text: str, n: int = 3) -> str:
    return " | ".join((text or "").strip().splitlines()[-n:])


def build(patch: str) -> tuple[int, str]:
    r = libcrs.apply_patch_build(patch)
    if r.retcode is None:
        return 1, _step(False, ran=False, reason=r.error)
    if r.retcode != 0:
        return 1, _step(False, reason=f"build failed (retcode {r.retcode}): {_tail(r.output)}")
    if not r.rebuild_id:
        return 1, _step(False, ran=False, reason="build succeeded but libCRS wrote no rebuild_id")
    return 0, _step(True, value=r.rebuild_id)


def _cache_path(pov: str, harness: str, build_id: str):
    d = paths.RESPONSES / "pov-cache"
    d.mkdir(parents=True, exist_ok=True)
    key = f"{libcrs.sha256_file(pov)[:24]}-{re.sub(r'[^A-Za-z0-9_.-]', '_', harness)}-" \
          f"{re.sub(r'[^A-Za-z0-9_.-]', '_', build_id) or 'base'}"
    return d / f"{key}.json"


def pov(pov_path: str, harness: str, build_id: str = "") -> tuple[int, str]:
    cache = _cache_path(pov_path, harness, build_id)
    if cache.is_file():
        return 0, cache.read_text().strip()
    if not libcrs.sidecar_runs(harness):
        # the sidecar rejects this harness name (HTTP 400): replay it here
        r, where = localrun.run(pov_path, harness, build_id), "local replay (sidecar rejects the harness name)"
    else:
        r, where = libcrs.run_pov(pov_path, harness, build_id), "run-pov"
    if where == "run-pov" and localrun.lost_devnull(r):
        # the runner lost /dev/null (a target deleted it): replay it here
        r, where = localrun.run(pov_path, harness, build_id), "local replay (runner lost /dev/null)"
    outcome, why = libcrs.pov_outcome(r)
    if outcome == libcrs.HANG and r.retcode != libcrs.TIMEOUT_RC:
        # libFuzzer reported the hang: for the scorer that is a crash on a
        # harness where hangs score, and no crash where .options neutralise it
        lim = scoring.limits(harness)
        outcome = libcrs.CRASH if lim.hangs_score else libcrs.NO_CRASH
        why = f"{why} ({'a crash' if lim.hangs_score else 'not a crash'} for the scorer: {lim.why})"
    if outcome not in (libcrs.CRASH, libcrs.NO_CRASH):
        # a hang or a PoV that never ran is not an answer: check_patch reads
        # it as inconclusive, never as "fixed" or "still crashes"
        return 1, f"run-pov gave no answer: {outcome}, {why}"
    crashed = outcome == libcrs.CRASH
    doc = {"schema": "pov-run/v1", "crashed": crashed,
           "reason": f"{where} {why} ({'base' if not build_id else build_id})"}
    if crashed:
        doc["output"] = r.output[-OUTPUT_MAX:]
    line = json.dumps(doc)
    cache.write_text(line + "\n")
    return 0, line


def test(patch: str) -> tuple[int, str]:
    r = libcrs.apply_patch_test(patch)
    if r.retcode is None:
        return 1, _step(False, ran=False, reason=r.error)
    if r.retcode == libcrs.TIMEOUT_RC:
        return 1, _step(False, reason="tests timed out (124)")
    if r.retcode != 0:
        return 1, _step(False, reason=f"tests failed (retcode {r.retcode}): {_tail(r.output)}")
    if _NO_TESTS.search(r.output or ""):
        return 0, _step(True, ran=False, reason="no test script")
    return 0, _step(True)


def _run(fn, argv, n_min, n_max, usage) -> int:
    if not n_min <= len(argv) <= n_max:
        print(f"usage: {usage}", file=sys.stderr)
        return 2
    rc, line = fn(*argv)
    print(line, file=sys.stdout if line.startswith("{") else sys.stderr)
    return rc


def build_main() -> int:
    return _run(build, sys.argv[1:], 1, 1, "crc-patch-build <patch>")


def pov_main() -> int:
    return _run(pov, sys.argv[1:], 2, 3, "crc-patch-pov <pov> <harness> [<rebuild_id>]")


def test_main() -> int:
    return _run(test, sys.argv[1:], 1, 1, "crc-patch-test <patch>")

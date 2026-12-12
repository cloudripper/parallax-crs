"""The CRC submission policy (`python:cc_fuzzer_crc.policy:accept`).

CRC scores a PoV against ground truth: one that crashes a build with every
known fix applied, or matches no CPV, is UNINTENDED_CRASH, and that counts
against accuracy exactly like a false one. So on top of cc-fuzzer's
memory-safety policy (ASan memory errors and null-deref SEGVs; no
generic-crash, OOM, timeout or leak report):

    an abort                The scorer counts any non-zero exit of the PoV run as
                            a crash and matches it to a CPV by the patches alone
                            (it crashes the base build and the build missing one
                            CPV's patch, not the all-patched build). An abort()
                            or failed assert() in the target's code is such a
                            crash, and CPVs are written that way (CWE-617: file's
                            apprentice_sort abort). A deadly signal, abort
                            or assertion failure with a symbolized frame in the
                            target is accepted. Leaks never score (the scorer
                            passes -detect_leaks=0).

    a hang or an OOM        they score on most harnesses too (the base-runner
                            passes -timeout=25 -rss_limit_mb=2560), but
                            slow benign inputs are common (351 in 85 min on
                            lcms). Accepted when scoring.accepts() allows the
                            class in this run (CRC_ACCEPT_HANGS /
                            CRC_ACCEPT_OOMS: off | delta (default) | all) and a
                            frame is in the target; the oracle has already
                            required a hang to outlast twice the timeout. The
                            diff test below does NOT apply to them: a hang CPV
                            can sit 235 lines from the nearest change, and the
                            diff test and the pre-existing check would both
                            withhold it though the scorer counts it. 3 of 79
                            delta CPVs are outside the
                            diff, these classes are capped at a couple of
                            submissions a run, and an unintended PoV beside two
                            intended ones costs ~1% of the find points.

    the build's sanitizer   the build the PoV is scored on decides what can
                            match a CPV: in an `undefined` build (SANITIZER,
                            as OSS-CRS sets it) a UBSan report is the crash
                            class, and accepted; elsewhere it is not

    full scan   accept
    delta       accept only when a frame is in the diff or in a function the
                diff changed; a crash far from the diff is most likely a
                pre-existing bug outside ground truth. A confirmed crash this
                rejects (DELTA_MISS) gets a second test in the promoter
                (basecheck): one that does not reproduce on the pre-delta
                build was caused by the delta and is accepted after all.
"""
from __future__ import annotations

import os
import re
from typing import Mapping

from cc_fuzzer_core import crs

from cc_fuzzer_crc import scoring


_MEMORY_SAFETY = crs.policy("builtin:memory-safety")
ABORTS = ("deadly-signal", "abort", "assertion-failure")
_SOURCE_LOC = re.compile(r" @ [^(\s][^\s]*:\d+$")              # "fn @ path:line", not "(binary+0x..)"
_NOT_TARGET = re.compile(r"__sanitizer_|__asan_|fuzzer::|compiler-rt|/libc\.|/libpthread|/usr/include/")
DELTA_MISS = "delta: no frame in the diff or a changed function (UNINTENDED_CRASH risk)"


def _ubsan_run(result: Mapping) -> bool:
    """A UBSan report in a target built with -fsanitize=undefined."""
    if (os.environ.get("SANITIZER") or "").lower() != "undefined":
        return False
    cat = str(result.get("category") or "")
    return cat.startswith("ubsan") or str(result.get("sanitizer") or "") == "undefined"


def _target_frame(result: Mapping) -> str:
    """The first frame in the target's own symbolized code, or ""."""
    for f in [result.get("top_frame") or "", *(result.get("frames") or [])]:
        if _SOURCE_LOC.search(f) and not _NOT_TARGET.search(f):
            return f
    return ""


def _target_abort(result: Mapping) -> str:
    """The target frame of an abort-class crash ("" when it is not one, or no
    frame is in the target's own symbolized code)."""
    if str(result.get("category") or "") not in ABORTS:
        return ""
    for f in [result.get("top_frame") or "", *(result.get("frames") or [])]:
        if _SOURCE_LOC.search(f) and not _NOT_TARGET.search(f):
            return f
    return ""


def accept(result: Mapping, ctx: Mapping | None = None):
    verdict, reason = _MEMORY_SAFETY(result, ctx)
    if verdict != crs.ACCEPT:
        where = _target_abort(result)
        if where:
            verdict, reason = crs.ACCEPT, f"{result.get('category')} in the target at {where}"
        kind = scoring.CATEGORY.get(str(result.get("category") or ""))
        if kind:
            ok, why = scoring.accepts(kind, delta=bool(result.get("delta_relevance")))
            where = _target_frame(result)
            if ok and where:
                # returns here: the diff test is for memory errors, where
                # unintended crashes are plentiful
                return crs.ACCEPT, f"a {kind} in the target at {where}: {why}"
            if ok:
                reason = f"a {kind} with no frame in the target's code"
            else:
                reason = why
    if verdict != crs.ACCEPT and _ubsan_run(result):
        verdict, reason = crs.ACCEPT, (f"{result.get('category') or 'undefined behaviour'} "
                                       f"in an undefined-sanitizer run")
    if verdict != crs.ACCEPT:
        return verdict, reason
    dr = result.get("delta_relevance")
    if not dr:
        return crs.ACCEPT, f"{reason}; full scan"
    if dr.get("error"):
        # an unreadable diff says nothing either way; do not throw away a true bug
        return crs.ACCEPT, f"{reason}; diff unreadable ({dr['error']}), not filtered"
    if dr.get("touches_diff"):
        where = (dr.get("frames_in_diff") or dr.get("functions_in_diff") or ["?"])[0]
        return crs.ACCEPT, f"{reason}; in the diff at {where}"
    return crs.REJECT, DELTA_MISS

"""The finder's final verifier: `libCRS run-pov` on the base build.

Reads verify-request/v1 on stdin, answers verify-verdict/v1 on stdout
(cc-fuzzer EMBEDDING §8). run-pov is the scorer's own replay, which is why
the profile declares this oracle authoritative: its confirmation upgrades a
weak local replay (the debug build links the fuzzer driver) to strong.

    no crash (retcode 0)                     rejected
    a crash report (non-zero + sanitizer)    confirmed
    a hang                                   confirmed when CRC_ACCEPT_HANGS is not
                                             off, hangs score on this harness, and
                                             a local replay at twice the scorer's
                                             timeout still hangs (a margin against
                                             inputs that are merely slow);
                                             otherwise inconclusive
    non-zero with no crash report            inconclusive
      (libCRS returns 1 when the runner is unavailable or the harness is
       unknown; libFuzzer's own timeout exits non-zero before 124)
    the runner lost /dev/null                local replay of the same
                                             fuzzing binary decides

The last row: the runner sidecar runs the harness as root with nothing
guarding /dev/null, and a target that removes its output file (nasm's harness
assembles to /dev/null) deletes it there. From then on run_fuzzer's own
`< /dev/null` fails and no run-pov runs at all. Our container keeps /dev/null
pinned (devnull), so the PoV is replayed here on the fuzzing binary the
sidecar would have run: crashing on every attempt confirms, anything else
stays inconclusive.
"""
from __future__ import annotations

import json
import sys

from cc_fuzzer_crc import libcrs, localrun, scoring

LOCAL_ATTEMPTS = 3

SCHEMA = "verify-verdict/v1"


def verdict(request: dict, *, timeout: int = 150) -> dict:
    pov = request.get("reproducer") or ""
    harness = request.get("harness") or ""
    if not pov or not harness:
        return {"schema": SCHEMA, "status": "inconclusive",
                "reason": "verify-request without reproducer or harness"}
    if not libcrs.sidecar_runs(harness):
        # the sidecar rejects the name (HTTP 400): the same build's binary decides
        cause = (f"the runner sidecar does not accept the harness name {harness!r} "
                 f"(HTTP 400), so run-pov cannot run it")
        local = _local(pov, harness, cause=cause)
        if local:
            return {"schema": SCHEMA, "status": "confirmed", "reason": local, "evidence": []}
        return {"schema": SCHEMA, "status": "inconclusive", "evidence": [],
                "reason": f"{cause}; the local replay did not crash on every attempt"}
    r = libcrs.run_pov(pov, harness, timeout=timeout)
    base = {"schema": SCHEMA, "evidence": [str(r.directory)]}
    outcome, why = libcrs.pov_outcome(r)
    if outcome == libcrs.NO_CRASH:
        return {**base, "status": "rejected", "reason": "libCRS run-pov: no crash on the base build"}
    if outcome == libcrs.CRASH:
        return {**base, "status": "confirmed",
                "reason": f"libCRS run-pov reproduced the crash on the base build ({why})"}
    if outcome == libcrs.HANG:
        held = _hang(pov, harness)
        if held:
            return {**base, "status": "confirmed", "reason": held}
    if localrun.lost_devnull(r):
        local = _local(pov, harness)
        if local:
            return {**base, "status": "confirmed", "reason": local}
        return {**base, "status": "inconclusive",
                "reason": "libCRS run-pov: the runner lost /dev/null (a target deleted it) "
                          "and the local replay did not crash on every attempt"}
    return {**base, "status": "inconclusive", "reason": f"libCRS run-pov: {outcome}, {why}"}


def _hang(pov: str, harness: str) -> str:
    """A reason string if this hang should count: hangs are wanted at all,
    score on this harness, and still hang at twice the scorer's timeout."""
    if scoring.mode(scoring.HANG) == "off":
        return ""
    lim = scoring.limits(harness)
    if not lim.hangs_score:
        return ""
    margin = 2 * lim.timeout_s
    r = localrun.run(pov, harness, flags=[f"-timeout={margin}", f"-rss_limit_mb={scoring.SCORER_RSS_MB}"],
                     timeout_s=margin + 30)
    if libcrs.pov_outcome(r)[0] == libcrs.HANG and r.retcode != libcrs.TIMEOUT_RC:
        return (f"libCRS run-pov hit libFuzzer's {lim.timeout_s} s timeout on the base build, and a local "
                f"replay still hung at {margin} s ({lim.why})")
    return ""


def _local(pov: str, harness: str, *, cause: str = "the runner lost /dev/null (a target deleted it), "
                                                   "so run-pov could not run") -> str:
    """A reason string if the base build crashes on every local replay."""
    whys = []
    for _ in range(LOCAL_ATTEMPTS):
        outcome, why = libcrs.pov_outcome(localrun.run(pov, harness))
        if outcome != libcrs.CRASH:
            return ""
        whys.append(why)
    return (f"{cause}; "
            f"the same fuzzing binary crashed on all {LOCAL_ATTEMPTS} local replays "
            f"({whys[-1]})")


def main() -> int:
    try:
        request = json.loads(sys.stdin.read() or "{}")
    except ValueError as e:
        print(json.dumps({"schema": SCHEMA, "status": "inconclusive",
                          "reason": f"unreadable verify-request: {e}"}))
        return 0
    try:
        out = verdict(request)
    except Exception as e:  # noqa: BLE001 - anything that is not a decision is inconclusive
        out = {"schema": SCHEMA, "status": "inconclusive", "reason": f"{type(e).__name__}: {e}"}
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

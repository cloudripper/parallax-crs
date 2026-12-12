"""Delta mode: does a crash reproduce without the delta?

The delta policy accepts a crash when a stack frame lands in the diff. That
misses bugs the diff causes but that crash elsewhere: on atlanta-nasm-delta-01
the diff breaks `tokenize`, and the stack-use-after-return it sets up fires in
`expand_mmac_params`, so the diff test alone withholds six confirmed hits
of the CPV.

The direct test is a differential one: build the tree with the diff reversed
(the pre-delta source) and replay the crash there.

    crashes on the delta build, not on the pre-delta one   delta-introduced
    crashes on both                                        pre-existing
    no answer (build failed, run-pov error)                unknown

The finder starts the pre-delta build in the background at boot (start()); its
rebuild id is kept in a state file so the promoter, in the finder or in a
`crc-promote-pov` process, can use it (verdict()).

The replay is local, on the downloaded pre-delta binary, not through libCRS
run-pov: the runner sidecar runs the harness as root with no /dev/null guard,
and one non-crashing nasm input there deletes the sidecar's /dev/null, after
which every run-pov -- the oracle's included -- fails without running. And
"crashes there" means the same bug: same category and crashing function. On
nasm the pre-delta binary only reports a leak for the CPV input.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from pathlib import Path

from cc_fuzzer_core.crash import classify as _classify

from cc_fuzzer_crc import libcrs, localrun, paths

logger = logging.getLogger(__name__)

INTRODUCED, PRE_EXISTING, UNKNOWN = "introduced", "pre-existing", "unknown"
# how long a triage waits for a pre-delta build that is still running
WAIT_S = int(os.environ.get("CRC_BASECHECK_WAIT_S", "900"))
ENABLED = os.environ.get("CRC_BASECHECK", "1") != "0"

_HUNK = re.compile(r"^@@ -(\d+(?:,\d+)?) \+(\d+(?:,\d+)?) @@(.*)$")
_INDEX = re.compile(r"^index (\w+)\.\.(\w+)(.*)$")


def reverse_diff(text: str) -> str:
    """The unified diff that undoes `text` (git or plain unified format)."""
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            a, b = ln[4:], lines[i + 1][4:]
            out.append("--- " + (b if b == "/dev/null" else re.sub(r"^b/", "a/", b)))
            out.append("+++ " + (a if a == "/dev/null" else re.sub(r"^a/", "b/", a)))
            i += 2
            continue
        m = _HUNK.match(ln)
        if m:
            out.append(f"@@ -{m.group(2)} +{m.group(1)} @@{m.group(3)}")
        elif ln.startswith("+"):
            out.append("-" + ln[1:])
        elif ln.startswith("-"):
            out.append("+" + ln[1:])
        elif ln.startswith("new file mode"):
            out.append("deleted" + ln[3:])
        elif ln.startswith("deleted file mode"):
            out.append("new" + ln[7:])
        elif _INDEX.match(ln):
            m = _INDEX.match(ln)
            out.append(f"index {m.group(2)}..{m.group(1)}{m.group(3)}")
        else:
            out.append(ln)
        i += 1
    return "\n".join(out)


def _state_path() -> Path:
    return paths.crc_dir() / "base-build.json"


def _write(doc: dict) -> None:
    p = _state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc))
    os.replace(tmp, p)


def state() -> dict:
    try:
        return json.loads(_state_path().read_text())
    except (OSError, ValueError):
        return {}


BUILD_ATTEMPTS, RETRY_S = 3, 60


def _build_error(r) -> str:
    """The build's own error, not libCRS's patch-applying chatter."""
    if r.error:
        return r.error
    lines = (r.stdout or "").strip().splitlines() + (r.stderr or "").strip().splitlines()
    errs = [ln.strip() for ln in lines if "error" in ln.lower()]
    return (errs[-1] if errs else " | ".join(lines[-3:])) or f"retcode {r.retcode}"


def build(diff: str | Path) -> dict:
    """Build the pre-delta tree once; record and return its state."""
    d = paths.crc_dir() / "base-check"
    d.mkdir(parents=True, exist_ok=True)
    rev = d / "reverse.diff"
    rev.write_text(reverse_diff(Path(diff).read_text(errors="surrogateescape")),
                   errors="surrogateescape")
    _write({"status": "building", "since": time.time()})
    t0 = time.monotonic()
    for attempt in range(1, BUILD_ATTEMPTS + 1):
        r = libcrs.apply_patch_build(rev)
        if r.retcode == 0 and r.rebuild_id:
            secs = round(time.monotonic() - t0)
            doc = {"status": "ready", "rebuild_id": r.rebuild_id, "seconds": secs,
                   "attempts": attempt}
            logger.info("pre-delta build ready (rebuild %s, %ds, attempt %d)", r.rebuild_id,
                        secs, attempt)
            break
        why = _build_error(r)
        doc = {"status": "failed", "reason": why[:300], "seconds": round(time.monotonic() - t0),
               "attempts": attempt}
        if attempt < BUILD_ATTEMPTS:
            # the rebuild runs in a fresh container that fetches the project's
            # dependencies again: a download that fails once usually succeeds
            # a minute later (e.g. Bazel rules fetched from GitHub)
            logger.warning("pre-delta build attempt %d failed (%s); retrying in %ds", attempt,
                           why[:200], RETRY_S * attempt)
            time.sleep(RETRY_S * attempt)
        else:
            logger.warning("pre-delta build failed %d times: %s", attempt, why[:300])
    _write(doc)
    return doc


def start(diff: str | Path | None) -> threading.Thread | None:
    """Start the pre-delta build in the background (delta mode only)."""
    if not ENABLED or not diff or not Path(diff).is_file():
        return None
    t = threading.Thread(target=build, args=(diff,), name="crc-base-build", daemon=True)
    t.start()
    return t


def _ready(wait_s: float) -> dict:
    deadline = time.monotonic() + wait_s
    while True:
        s = state()
        if s.get("status") != "building" or time.monotonic() >= deadline:
            return s
        time.sleep(5)


ATTEMPTS = 3


def _function(top_frame: str) -> str:
    """"fn @ file:line" -> "fn" (lines move between the two builds)."""
    return (top_frame or "").split(" @ ", 1)[0].strip()


def verdict(pov: str, harness: str, *, category: str, top_frame: str,
            wait_s: float = WAIT_S) -> tuple[str, str]:
    """(INTRODUCED | PRE_EXISTING | UNKNOWN, why) for a crash of `category`
    at `top_frame` on the delta build."""
    s = _ready(wait_s)
    if s.get("status") != "ready":
        return UNKNOWN, f"no pre-delta build ({s.get('status') or 'not started'}" \
                        f"{': ' + s['reason'] if s.get('reason') else ''})"
    if localrun.binary(harness, s["rebuild_id"]) is None:
        return UNKNOWN, f"pre-delta binary for {harness} unavailable (rebuild {s['rebuild_id']})"
    fn, seen = _function(top_frame), []
    for _ in range(ATTEMPTS):
        r = localrun.run(pov, harness, s["rebuild_id"])
        if r.retcode is None:
            return UNKNOWN, f"pre-delta replay failed: {r.error}"
        cl = _classify.classify(r.output, r.retcode)
        if cl.is_crash and cl.category == category and _function(cl.top_frame) == fn:
            return PRE_EXISTING, (f"same {category} in {fn or '?'} on the pre-delta build "
                                  f"(rebuild {s['rebuild_id']})")
        seen.append(f"{cl.category} in {_function(cl.top_frame) or '?'}" if cl.is_crash
                    else "no crash")
    return INTRODUCED, (f"{category} in {fn or '?'} on the delta build; pre-delta build "
                        f"(rebuild {s['rebuild_id']}): {', '.join(sorted(set(seen)))}")

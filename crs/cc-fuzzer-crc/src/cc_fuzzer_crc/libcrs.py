"""One libCRS call each: run-pov, apply-patch-build, apply-patch-test.

libCRS answers through a response directory (`retcode`, `stdout.log`,
`stderr.log`, and `rebuild_id` for a build). Every call gets its own
directory under paths.RESPONSES so the audit trail keeps them.

    run-pov            retcode 0 = no crash, 124 = the sidecar's own 30 s timeout,
                       other = non-zero: a crash, or NOT (see pov_outcome)
    apply-patch-build  retcode 0 = built; rebuild_id names the patched build
    apply-patch-test   retcode 0 = passed, or no test script (by contract)
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from cc_fuzzer_crc import paths

TIMEOUT_RC = 124
LIBCRS = os.environ.get("CRC_LIBCRS", "libCRS")


@dataclass(frozen=True)
class Response:
    retcode: int | None        # None: libCRS gave no retcode (it failed itself)
    stdout: str
    stderr: str
    directory: Path
    rebuild_id: str = ""
    error: str = ""

    @property
    def output(self) -> str:
        return (self.stderr or "") + ("\n" + self.stdout if self.stdout else "")


# A sanitizer / libFuzzer crash report: what makes a non-zero run-pov a crash.
_CRASH = re.compile(r"ERROR: (Address|Memory|Thread|Leak|UndefinedBehavior)Sanitizer|"
                    r"SUMMARY: \w+Sanitizer|: runtime error: |ERROR: libFuzzer: deadly signal|"
                    r"ERROR: libFuzzer: (out-of-memory|fuzz target exited)")
# libFuzzer's own -timeout=25 fires before the sidecar's 30 s, so a hang
# exits non-zero with this, not 124.
_HANG = re.compile(r"ERROR: libFuzzer: timeout|ALARM: working on the last Unit")
# The scorer passes -detect_leaks=0 and reads output with only a leak report
# as no crash (crsbench infrastructure._is_leak_only_exit); so do we.
_LEAK = re.compile(r"LeakSanitizer:|detected memory leaks")
_NOT_LEAK = re.compile(r"ERROR: (Address|Memory|Thread|UndefinedBehavior)Sanitizer|: runtime error: |"
                       r"ERROR: libFuzzer: (deadly signal|out-of-memory|fuzz target exited)|"
                       r"AddressSanitizer:DEADLYSIGNAL")
# libCRS writes retcode 1 for these too, with the error text in stderr.log
# (libCRS/local.py): the PoV never ran.
_INFRA = re.compile(r"Runner unavailable|HTTP Error \d+|HTTPError|URLError|urlopen error|"
                    r"Connection (refused|reset)|harness .* not found|No such harness", re.I)

CRASH, NO_CRASH, HANG, UNKNOWN = "crash", "no-crash", "hang", "unknown"


# The oss-crs runner sidecar accepts only harness names matching this
# (runner-sidecar/server.py _SAFE_PATH_COMPONENT_RE) and answers anything else
# with HTTP 400. Some targets ship such names: dav1d's harness is the wrapper
# `dav1d_fuzzer_mt@NO_OOM`, which the scorer's own replay runs fine.
_SIDECAR_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def sidecar_runs(harness: str) -> bool:
    """Whether `libCRS run-pov` can run this harness at all."""
    return bool(_SIDECAR_NAME.match(harness or ""))


def pov_outcome(r: "Response") -> tuple[str, str]:
    """(outcome, why) for a run-pov response. Only a sanitizer or libFuzzer
    crash report makes a non-zero retcode a crash: libCRS also returns 1
    when the runner is unavailable or the harness is unknown, and a hang
    exits non-zero through libFuzzer's own timeout."""
    if r.retcode is None:
        return UNKNOWN, r.error or "no retcode"
    if r.retcode == 0:
        return NO_CRASH, "retcode 0"
    if r.retcode == TIMEOUT_RC:
        return HANG, "retcode 124 (sidecar timeout)"
    out = r.output
    if _LEAK.search(out) and not _NOT_LEAK.search(out):
        return NO_CRASH, f"retcode {r.retcode}: a leak report only (the scorer runs -detect_leaks=0)"
    if _CRASH.search(out):
        return CRASH, f"retcode {r.retcode} with a crash report"
    if _HANG.search(out):
        return HANG, f"retcode {r.retcode}: libFuzzer timeout"
    if _INFRA.search(out):
        line = next((ln for ln in out.splitlines() if _INFRA.search(ln)), "")
        return UNKNOWN, f"retcode {r.retcode} but the PoV did not run: {line.strip()[:200]}"
    return UNKNOWN, (f"retcode {r.retcode} with no crash report"
                     + (f": {out.strip().splitlines()[-1][:200]}" if out.strip() else " and no output"))


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except OSError:
        return ""


def _new_dir(kind: str, key: str) -> Path:
    d = paths.RESPONSES / kind / f"{time.strftime('%Y%m%dT%H%M%S')}-{key[:12]}-{uuid.uuid4().hex[:6]}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _call(kind: str, arg, extra: list, key: str, timeout: int) -> Response:
    """`libCRS <kind> <arg> <response_dir> <extra...>`."""
    d = _new_dir(kind, key)
    cmd = [LIBCRS, kind, str(arg), str(d), *extra]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return Response(None, "", "", d, error=f"libCRS {kind} timed out after {timeout}s")
    except OSError as e:
        return Response(None, "", "", d, error=f"cannot run libCRS: {e}")
    raw = _read(d / "retcode").strip()
    try:
        rc = int(raw)
    except ValueError:
        rc = None
    err = "" if rc is not None else (
        f"libCRS {kind} wrote no retcode (exit {p.returncode}): "
        + " | ".join((p.stderr or p.stdout or "").strip().splitlines()[-3:]))
    return Response(rc, _read(d / "stdout.log"), _read(d / "stderr.log"), d,
                    _read(d / "rebuild_id").strip(), err)


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def run_pov(pov, harness: str, rebuild_id: str = "", *, timeout: int = 300) -> Response:
    """`libCRS run-pov <pov> <dir> --harness H [--rebuild-id R]`."""
    extra = ["--harness", harness] + (["--rebuild-id", rebuild_id] if rebuild_id else [])
    return _call("run-pov", pov, extra, sha256_file(pov), timeout)


# The builder a patched rebuild runs through. A CRS with several target
# builders (the finder: build, debug-build, coverage-build, codeql-build) must
# name one: without it the sidecar falls back to the project's bare `compile`,
# which exports no harness binaries, and `run-pov --rebuild-id` answers 404.
# The patcher has a single builder and leaves it unset.
BUILDER_ENV = "CRC_REBUILD_BUILDER"


def apply_patch_build(patch, *, timeout: int = 3600, builder: str | None = None) -> Response:
    name = builder if builder is not None else os.environ.get(BUILDER_ENV, "")
    extra = ["--builder-name", name] if name else []
    return _call("apply-patch-build", patch, extra, sha256_file(patch), timeout)


def apply_patch_test(patch, *, timeout: int = 3600) -> Response:
    return _call("apply-patch-test", patch, [], sha256_file(patch), timeout)

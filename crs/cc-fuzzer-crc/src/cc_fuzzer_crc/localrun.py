"""Run a PoV here the way libCRS run-pov runs it in the runner sidecar.

The sidecar runs the harness as root with nothing guarding /dev/null. A target
that removes its output file (nasm's harness assembles to /dev/null) deletes
it there on the first non-crashing input, and from then on run_fuzzer's own
`< /dev/null` fails: every run-pov -- the oracle's, the patcher's after-checks
and neighbour variants -- returns 1 without running the harness.

When run-pov fails that way (lost_devnull), the callers replay here instead,
where /dev/null is pinned (devnull): the same binary (the base build, or a
rebuild downloaded with `download-build-output --rebuild-id`), the same
libFuzzer flags as the sidecar's run_fuzzer (`-detect_leaks=0` among them: nasm
leaks on every error), and the result classified by libcrs.pov_outcome, as a
run-pov response would be.
"""
from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path

from cc_fuzzer_crc import devnull, libcrs, paths

logger = logging.getLogger(__name__)

NO_DEVNULL = "/dev/null: No such file or directory"
# run_fuzzer's flags in the runner sidecar (seen in run-pov's stdout.log)
FLAGS = ["-rss_limit_mb=2560", "-timeout=25"]
TIMEOUT_S = 60


def lost_devnull(r: "libcrs.Response") -> bool:
    """run-pov did not run the harness because the runner lost /dev/null."""
    return r.retcode not in (0, None) and NO_DEVNULL in r.output \
        and libcrs.pov_outcome(r)[0] == libcrs.UNKNOWN


def binary(harness: str, rebuild_id: str = "") -> Path | None:
    """The harness binary of the base build, or of a rebuild (downloaded once)."""
    if not rebuild_id:
        b = paths.OUT / harness
    else:
        d = paths.crc_dir() / "rebuilds" / str(rebuild_id)
        b = d / harness
        if not b.is_file():
            try:
                subprocess.run([libcrs.LIBCRS, "download-build-output", "build", str(d),
                                "--rebuild-id", str(rebuild_id)], capture_output=True,
                               text=True, timeout=600)
            except (OSError, subprocess.TimeoutExpired) as e:
                logger.warning("cannot download rebuild %s: %s", rebuild_id, e)
    return b if b.is_file() and os.access(b, os.X_OK) else None


def run(pov: str, harness: str, rebuild_id: str = "", *, flags=None,
        timeout_s: int = TIMEOUT_S) -> "libcrs.Response":
    """One run, as a libCRS Response (retcode None when it could not run).
    `flags` replace the sidecar's FLAGS (the oracle's hang margin)."""
    b = binary(harness, rebuild_id)
    where = Path(pov).parent
    if b is None:
        return libcrs.Response(None, "", "", where,
                               error=f"no local binary for {harness}"
                                     f"{f' (rebuild {rebuild_id})' if rebuild_id else ''}")
    devnull.restore()
    try:
        p = subprocess.run([str(b), *(FLAGS if flags is None else flags), str(pov), "-detect_leaks=0"],
                           capture_output=True, timeout=timeout_s, stdin=subprocess.DEVNULL,
                           cwd=str(b.parent))
    except subprocess.TimeoutExpired:
        return libcrs.Response(libcrs.TIMEOUT_RC, "", "", where)
    except OSError as e:
        return libcrs.Response(None, "", "", where, error=f"cannot run {b}: {e}")
    return libcrs.Response(p.returncode, p.stdout.decode("utf-8", "replace"),
                           p.stderr.decode("utf-8", "replace"), where)

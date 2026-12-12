"""The audit bundle a node leaves at exit.

Everything that explains a submission, or its absence: the campaign state
(ledger/events, fuzz-config.json with its determinism block, cull intakes and
feedback.jsonl, our triage-export/v1 and patch-export/v1 files, the
pov-cluster/v1 file, budget status) plus cull's SARIF. Input copies are left
out. The bundle goes into a directory the runner registered as a libCRS log
dir, so it survives the container; `cc-fuzzer cull diff` compares two runs'
intakes provenance-first.
"""
from __future__ import annotations

import json
import logging
import shutil
import time
from pathlib import Path

from cc_fuzzer_crc import paths

logger = logging.getLogger("cc_fuzzer_crc.report")

_SKIP = ("candidates", "povs")      # under state/crc: input copies, not evidence


def bundle(dest: Path, *, extra: dict | None = None, files=(), name: str | None = None) -> Path:
    """Copy the evidence into dest/<name> (default crc-report-<ts>) and return
    that directory. It is built beside its target and renamed into place, so
    a container killed mid-copy (the run timeout does that) leaves the last
    complete bundle, never a truncated one; a fixed `name` is replaced."""
    dest = Path(dest)
    name = name or f"crc-report-{time.strftime('%Y%m%dT%H%M%S')}"
    final, tmp = dest / name, dest / f".{name}.tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    state = paths.state_dir()
    if state.is_dir():
        def ignore(d, names):
            return [n for n in names if Path(d).name == "crc" and n in _SKIP]
        try:
            shutil.copytree(state, tmp / "state", ignore=ignore, dirs_exist_ok=True)
        except (OSError, shutil.Error) as e:
            logger.warning("report: state copy incomplete: %s", e)
    for f in files:
        f = Path(f)
        if f.is_file():
            shutil.copy2(f, tmp / f.name)
    (tmp / "summary.json").write_text(json.dumps(extra or {}, indent=1, sort_keys=True,
                                                 default=str))
    old = dest / f".{name}.old"
    shutil.rmtree(old, ignore_errors=True)
    if final.exists():
        final.rename(old)
    tmp.rename(final)
    shutil.rmtree(old, ignore_errors=True)
    logger.info("audit bundle: %s", final)
    return final

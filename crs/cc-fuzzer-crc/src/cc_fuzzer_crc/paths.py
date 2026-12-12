"""Where things live inside a CRC container. Each is overridable by env so
the tests (and a local run outside Docker) can point them elsewhere."""
from __future__ import annotations

import os
from pathlib import Path


def _p(env: str, default: str) -> Path:
    return Path(os.environ.get(env) or default)


# cc-fuzzer's campaign: PROJECT_ROOT, with state under fuzz/state
STATE_ROOT = _p("CRC_STATE_ROOT", "/work/cc-fuzzer")

# Agents and the fuzzer write here; only our code promotes out of them.
POV_CANDIDATES = _p("CRC_POV_CANDIDATES", "/work/pov-candidates")
PATCH_CANDIDATES = _p("CRC_PATCH_CANDIDATES", "/work/patch-candidates")

# Submission directories (watched by libCRS / the patcher's submitter).
POV_OUT = _p("CRC_POV_OUT", "/artifacts/povs")
PATCHES = _p("CRC_PATCHES", "/patches")

# libCRS response directories, kept for the audit trail.
RESPONSES = _p("CRC_RESPONSES", "/work/crc-responses")

# Build outputs as the finder's tools already lay them out (crs/tools/common.py).
OUT = _p("CRC_OUT", "/out")
DEBUG_BUILD = _p("CRC_DEBUG_BUILD", "/work/debug-build")
CODEQL_DB = _p("CRC_CODEQL_DB", "/work/codeql/db")
CULL_OUT = _p("CRC_CULL_OUT", "/work/cull")


def protected_dirs() -> list[str]:
    return [str(POV_OUT), str(PATCHES)]


def state_dir() -> Path:
    return STATE_ROOT / "fuzz" / "state"


def crc_dir() -> Path:
    """Our own files inside the campaign state (never read by the core)."""
    d = state_dir() / "crc"
    d.mkdir(parents=True, exist_ok=True)
    return d

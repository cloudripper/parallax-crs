"""The per-container cc-fuzzer campaign: PROJECT_ROOT/fuzz/state.

The core keeps its ledger, events, cull intake and feedback under the
campaign's state dir. A CRC container has no `fuzz/` tree of its own, so we
make one under /work and point PROJECT_ROOT at it, which is also how the
`cc-fuzzer` CLI an agent runs finds the same campaign.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from cc_fuzzer_core import paths as core_paths

from cc_fuzzer_crc import paths


def ensure(config: dict, root: Path | None = None):
    """Create the campaign, write its fuzz-config.json, export PROJECT_ROOT."""
    root = Path(root or paths.STATE_ROOT)
    state = root / "fuzz" / "state"
    state.mkdir(parents=True, exist_ok=True)
    tmp = state / ".fuzz-config.json.tmp"
    tmp.write_text(json.dumps(config, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, state / "fuzz-config.json")
    os.environ["PROJECT_ROOT"] = str(root)
    return core_paths.campaign(project_root=root)


def load():
    """The campaign ensure() made (for a CLI entry point in the same container)."""
    return core_paths.campaign(project_root=os.environ.get("PROJECT_ROOT") or paths.STATE_ROOT)


def config(c) -> dict:
    from cc_fuzzer_core import config as core_config
    return core_config.load(c)

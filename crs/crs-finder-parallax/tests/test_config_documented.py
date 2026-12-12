"""Every knob the code reads is documented in crs.yaml.

crs.yaml is the CRS's configuration reference: each knob appears there, set
or as a commented line with its default. This test collects the CRC_*,
CRS_* and CULL_* variables the code reads and fails when one is missing, so a
new knob cannot ship undocumented.
"""
from __future__ import annotations

import re
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent            # crs-finder-parallax
REPO = HERE.parent                                        # crs/
ADAPTER = REPO / "cc-fuzzer-crc" / "src" / "cc_fuzzer_crc"
PATCHER = REPO / "crs-patcher-parallax"

# any quoted name: reads go through environ.get(...), environ[...], lookup
# tables (scoring._ENV) and *_ENV constants alike
_PY = re.compile(r"""["']((?:CRC|CRS|CULL)_[A-Z][A-Z0-9_]*)["']""")
_SH = re.compile(r"\$\{?((?:CRC|CRS|CULL)_[A-Z0-9_]+)")

# set by our own code for other processes, not knobs
INTERNAL = {"CRC_HARNESS", "CRC_DELTA_DIFF", "CRC_ORCHESTRATOR_WRITABLE", "CRC_ORCHESTRATE_LOG", "CRC_WORKERS_LOG",
            "CRC_CARDS_NEXT", "CRC_ESCALATIONS",
            "CRC_DISPATCH_FACTS", "CRC_FRONTIER_CMD", "CRC_FRONTIER_CACHE_S"}
# read only by the experimental / probe entrypoints (need
# CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS=1) and the crs-afl tool, which has no build
EXPERIMENTAL = {"CRS_GRAPH_WARMUP", "CRS_GRAPH_ROUND_TIMEOUT", "CRS_GRAPH_BUDGET",
                "CRS_GRAPH_MAX_ROUNDS", "CRS_AFL_RUNDIR", "CRS_AFL_OUT"}
PATCHER_ONLY = re.compile(r"^CRC_(PATCH|NEIGHBOUR)")      # CRC_PATCHES too


def _read(paths) -> set:
    names = set()
    for root in paths:
        for f in Path(root).rglob("*"):
            if not f.is_file() or "/tests/" in str(f) or "/build/" in str(f) or "__pycache__" in str(f):
                continue
            if f.suffix == ".py":
                names |= {g for m in _PY.finditer(f.read_text(errors="replace")) for g in m.groups() if g}
            elif f.suffix in ("", ".sh") and f.parent.name in ("builder", "entrypoint", "bin"):
                names |= set(_SH.findall(f.read_text(errors="replace")))
    return names - INTERNAL


def _documented(yaml_path: Path) -> str:
    return yaml_path.read_text()


def test_every_finder_knob_is_in_the_finder_crs_yaml():
    names = _read([HERE / "crs", HERE / "builder", ADAPTER]) - EXPERIMENTAL
    names = {n for n in names if not PATCHER_ONLY.match(n)}
    doc = _documented(REPO.parent / "oss-crs" / "crs.yaml")
    missing = sorted(n for n in names if not re.search(rf"\b{n}\b", doc))
    assert not missing, f"knobs read in code but not documented in the finder crs.yaml: {missing}"


def test_every_patcher_knob_is_in_the_patcher_crs_yaml():
    names = _read([PATCHER / "agents", PATCHER / "bin", PATCHER / "patcher.py"])
    adapter = _read([ADAPTER])
    patcher_side = {"CRC_PATCH_TIMEOUT_S", "CRC_NEIGHBOUR_MAX_OFFSETS", "CRC_PROTECTED_DIRS",
                    "CRC_RESERVE", "CRC_MAX_POLICY_REFUSALS"} & (adapter | names)
    names = (names | patcher_side) - EXPERIMENTAL
    doc = _documented(PATCHER / "oss-crs" / "crs.yaml")
    missing = sorted(n for n in names if not re.search(rf"\b{n}\b", doc))
    assert not missing, f"knobs read in code but not documented in the patcher crs.yaml: {missing}"


def test_the_collector_sees_the_known_knobs():
    """Guard the guard: the regexes find knobs of each shape."""
    names = _read([HERE / "crs", HERE / "builder", ADAPTER])
    for n in ("CRC_FIND_CAP_USD", "CRC_DRY_ROUNDS", "CRC_COVERAGE_LLD", "CULL_BUDGET_S",
              "CRC_ACCEPT_HANGS", "CRC_FUZZ_MODE", "CRC_BOOT_FACTS"):
        assert n in names, n

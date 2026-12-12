"""The adapter wheel the patcher image installs matches this source tree.

The patcher's image cannot read crs/cc-fuzzer-crc (its build context is its own
directory), so it installs crs/crs-patcher-parallax/vendor/wheels. A source
change without scripts/vendor-wheels.sh would ship a stale adapter; this fails
first. The finder's image installs this source directly.
"""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "cc_fuzzer_crc"
CRS = Path(__file__).resolve().parents[2]
WHEELS = CRS / "crs-patcher-parallax" / "vendor" / "wheels"


def test_vendored_adapter_matches_source():
    wheels = sorted(WHEELS.glob("cc_fuzzer_crc-*.whl"))
    assert len(wheels) == 1, "expected one vendored cc_fuzzer_crc wheel"
    with zipfile.ZipFile(wheels[0]) as z:
        shipped = {Path(n).name: z.read(n) for n in z.namelist()
                   if n.startswith("cc_fuzzer_crc/") and n.endswith(".py")}
        meta = next(z.read(n).decode() for n in z.namelist() if n.endswith(".dist-info/METADATA"))
    source = {p.name: p.read_bytes() for p in SRC.glob("*.py")}
    stale = sorted(n for n in source.keys() | shipped.keys() if source.get(n) != shipped.get(n))
    assert not stale, f"rerun scripts/vendor-wheels.sh ({', '.join(stale)} differ)"
    # the declared dependencies too (pyproject.toml), not only the code
    assert "Requires-Dist: cc-fuzzer-core>=1.0.0" in meta, "rerun scripts/vendor-wheels.sh"


def test_the_checksums_cover_the_vendored_wheel():
    sums = dict(line.split()[::-1] for line in (WHEELS / "SHA256SUMS").read_text().splitlines())
    files = sorted(p.name for p in WHEELS.glob("*.whl"))
    assert sorted(n.removeprefix("./") for n in sums) == files
    for name, digest in sums.items():
        assert hashlib.sha256((WHEELS / name.removeprefix("./")).read_bytes()).hexdigest() == digest


def test_nothing_but_the_adapter_is_vendored():
    """cc-fuzzer-core comes from its pinned public source, never a wheel here."""
    repo = CRS.parent
    stray = [p for p in repo.rglob("*.whl")
             if ".venv" not in p.parts and not (p.parent == WHEELS and p.name.startswith("cc_fuzzer_crc-"))]
    assert not stray, stray

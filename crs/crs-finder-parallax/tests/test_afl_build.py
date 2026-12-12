"""crs-afl resolves the AFL build without --build-dir through the `afl` build
variant: the local copy when it is there, else the libCRS `afl` output, and
otherwise a clear exit, never the libFuzzer build."""
import re
from pathlib import Path

import pytest

from crs.tools import afl, common

FINDER = Path(__file__).resolve().parents[1]


def test_the_afl_variant_matches_the_key_build_afl_submits():
    key, local = common.BUILD_VARIANTS["afl"]
    script = (FINDER / "builder" / "build_afl").read_text()
    assert re.search(rf'^libCRS submit-build-output "\$OUT" {key}$', script, re.M)
    assert local == Path("/work/afl-build")


def _variant(monkeypatch, local):
    monkeypatch.setitem(common.BUILD_VARIANTS, "afl", ("afl", local))
    monkeypatch.setattr(afl, "BUILD_VARIANTS", common.BUILD_VARIANTS)


def test_an_explicit_build_dir_wins(tmp_path):
    assert afl._afl_build_dir(str(tmp_path)) == tmp_path


def test_a_local_afl_build_is_used(monkeypatch, tmp_path):
    local = tmp_path / "afl-build"
    local.mkdir()
    (local / "harness").write_bytes(b"x")
    _variant(monkeypatch, local)
    monkeypatch.setattr(afl, "libcrs_download", lambda *a: pytest.fail("no download needed"))
    assert afl._afl_build_dir(None) == local


def test_the_afl_build_is_downloaded_under_its_key(monkeypatch, tmp_path):
    local = tmp_path / "afl-build"
    _variant(monkeypatch, local)
    asked = []

    def download(key, dst):
        asked.append(key)
        dst.mkdir(parents=True)
        (dst / "harness").write_bytes(b"x")
        return True

    monkeypatch.setattr(afl, "libcrs_download", download)
    assert afl._afl_build_dir(None) == local and asked == ["afl"]


def test_no_afl_build_exits_with_how_to_get_one(monkeypatch, tmp_path):
    _variant(monkeypatch, tmp_path / "afl-build")
    monkeypatch.setattr(afl, "libcrs_download", lambda key, dst: False)
    with pytest.raises(SystemExit, match="afl-build"):
        afl._afl_build_dir(None)

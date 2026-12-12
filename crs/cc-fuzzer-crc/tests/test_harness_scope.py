"""The gate hook keeps the agents to the challenge's designated harness: a CPV
must be found through it (CRC: "one designated fuzzing harness")."""
from __future__ import annotations

import pytest

from cc_fuzzer_crc import gatehook, paths


@pytest.fixture
def out(tmp_path, monkeypatch):
    d = tmp_path / "out"
    d.mkdir()
    for name in ("jq_fuzz_fixed", "jq_fuzz_parse", "llvm-symbolizer", "libfoo.so"):
        f = d / name
        f.write_text("x")
        f.chmod(0o755)
    (d / "jq_fuzz_fixed.options").write_text("[libfuzzer]\n")
    monkeypatch.setattr(paths, "OUT", d)
    monkeypatch.setattr(paths, "DEBUG_BUILD", tmp_path / "none")
    monkeypatch.setenv("CRC_HARNESS", "jq_fuzz_fixed")
    monkeypatch.delenv("CRC_HARNESS_SCOPE", raising=False)
    return d


def _bash(cmd):
    return gatehook.decide({"tool_name": "Bash", "tool_input": {"command": cmd}})


@pytest.mark.parametrize("cmd", [
    "/out/jq_fuzz_parse /work/pov-candidates/x",
    "cd /out && ./jq_fuzz_parse -runs=1 x",
    "cd /out; jq_fuzz_parse x",
    "crs-fuzz add-seeds --harness jq_fuzz_parse /tmp/seeds",
    "libCRS run-pov x /tmp/r --harness=jq_fuzz_parse",
    "for i in 1 2; do /out/jq_fuzz_parse $i; done",
])
def test_another_harness_is_denied(out, cmd):
    ok, why = _bash(cmd)
    assert not ok and "designated harness, `jq_fuzz_fixed`" in why


@pytest.mark.parametrize("cmd", [
    "/out/jq_fuzz_fixed -runs=1 /work/pov-candidates/x",
    "crs-fuzz add-seeds --harness jq_fuzz_fixed /tmp/seeds",
    "ls -la /out",
    "/out/llvm-symbolizer --version",
    "cat /out/jq_fuzz_fixed.options",
    "grep -rn jq_fuzz_parse /src/jq/tests",      # naming it in text is fine
])
def test_the_designated_harness_and_other_work_are_allowed(out, cmd):
    assert _bash(cmd) == (True, "")


def test_the_scope_can_be_turned_off(out, monkeypatch):
    monkeypatch.setenv("CRC_HARNESS_SCOPE", "any")
    assert _bash("/out/jq_fuzz_parse x") == (True, "")
    # a typo keeps the scope
    for typo in ("anything", "off", "desginated", "ANY "):
        monkeypatch.setenv("CRC_HARNESS_SCOPE", typo)
        assert _bash("/out/jq_fuzz_parse x")[0] is (typo.strip().lower() == "any"), typo
    monkeypatch.setenv("CRC_HARNESS_SCOPE", "designated")
    monkeypatch.delenv("CRC_HARNESS")
    assert _bash("/out/jq_fuzz_parse x") == (True, "")     # no harness known: no scope


def test_site_cap_defaults_to_two():
    from cc_fuzzer_crc import promote
    assert promote.SITE_MAX == 2

"""cull in the finder, against the pinned cull and cc-fuzzer (no CodeQL needed).

fixtures/cull-bug-candidates.sarif is written by the pinned cull's own
writer (cc-fuzzer's tests/fixtures/cull/make_fixture.py): evidence 1.8.0,
the call graph and per-result triageScore that `cull rerank --diff` reads,
and input hints with exact bytes.
"""
from __future__ import annotations

import json
import shutil

import pytest

from conftest import FIX

SARIF = FIX / "cull-bug-candidates.sarif"
needs_cull = pytest.mark.skipif(not shutil.which("cull"), reason="cull not installed")

# changes parse_chunk (src/parse.c:120, harness tier, position 5)
DIFF = ("--- a/src/parse.c\n+++ b/src/parse.c\n@@ -118,5 +118,5 @@ int parse_chunk(void)\n"
        " a\n b\n-c\n+d\n e\n")


def _c(cid, tier, pos, label=None):
    return {"candidate_id": cid, "reach_tier": tier, "position": pos,
            "diff_proximity": {"label": label} if label else None}


def _campaign(delta):
    from cc_fuzzer_crc import campaign, profile
    cfg = profile.finder(delta=delta)
    return campaign.ensure(cfg), cfg


def _ids(r, key="queue"):
    return [c["candidate_id"] for c in r[key]]


def test_full_mode_keeps_culls_order():
    from cc_fuzzer_crc import cullflow, profile
    cands = [_c("i", "indirect", 1), _c("a", "harness", 2), _c("b", "harness", 3, "in-diff"),
             _c("n", "none-found", 4)]
    r = cullflow.ordered(cands, config=profile.finder(delta=False), delta=False)
    assert _ids(r) == ["i", "a", "b"] and _ids(r, "held") == ["n"]      # tier does not reorder


def test_delta_mode_is_diff_first_and_admits_none_found_in_the_diff():
    from cc_fuzzer_crc import cullflow, profile
    cands = [_c("h1", "harness", 1), _c("h2", "harness", 2, "changed-function"),
             _c("h3", "harness", 3, "in-diff"), _c("i1", "indirect", 4, "in-diff"),
             _c("n1", "none-found", 5, "in-diff"), _c("n2", "none-found", 6)]
    r = cullflow.ordered(cands, config=profile.finder(delta=True), delta=True,
                         budget_remaining=0.1)
    # diff proximity first across the reached tiers, then cull's order
    assert _ids(r) == ["h3", "i1", "h2", "h1", "n1"] and _ids(r, "held") == ["n2"]


@needs_cull
def test_intake_checks_and_reads_the_real_sarif(crc):
    from cc_fuzzer_crc import cullflow
    c, cfg = _campaign(False)
    assert cullflow.check(SARIF) == []
    doc = cullflow.run_intake(c, SARIF, config=cfg)
    assert doc["counts"]["candidates"] == 6
    assert doc["degraded_fields"] == []
    assert doc["provenance"]["evidence_version"] == "1.8.0"
    assert {(x["id_source"], x["reach_source"], x["confidence_source"])
            for x in doc["candidates"]} == {("cull", "cull", "cull")}


@needs_cull
def test_a_sarif_that_breaks_culls_contract_is_not_taken(crc, tmp_path):
    from cc_fuzzer_crc import cullflow
    c, cfg = _campaign(False)
    doc = json.loads(SARIF.read_text())
    doc["runs"][0]["results"][0]["properties"]["cull/v1"]["position"] = 7
    bad = tmp_path / "bad.sarif"
    bad.write_text(json.dumps(doc))
    assert cullflow.check(bad)
    assert cullflow.run_intake(c, bad, config=cfg) is None
    assert cullflow.run_intake(c, tmp_path / "missing.sarif", config=cfg) is None


def test_intake_off_is_none(crc):
    from cc_fuzzer_crc import cullflow
    c, cfg = _campaign(False)
    cfg["features"]["cull_intake"] = False
    assert cullflow.run_intake(c, SARIF, config=cfg) is None
    assert cullflow.find_sarif(crc.tmp) is None


@needs_cull
def test_delta_ranking_comes_from_cull_rerank(crc, tmp_path):
    """`cull rerank --diff` (no CodeQL): parse_chunk is in the diff, so it gets
    cull's own label and leads its tier; provenance names the diff."""
    from cc_fuzzer_crc import cullflow
    c, cfg = _campaign(True)
    diff = tmp_path / "d.diff"
    diff.write_text(DIFF)
    ranking = cullflow.Ranking(c, cfg, base=SARIF, work=tmp_path / "cull", diff=diff)
    doc = ranking.refresh(with_feedback=False)
    assert (tmp_path / "cull" / "ranked-001.sarif").is_file()
    assert doc["provenance"]["diff_sha256"]
    chunk = next(x for x in doc["candidates"] if x["function"] == "parse_chunk")
    assert chunk["diff_proximity"]["label"] == "in-diff"
    assert chunk["diff_proximity"].get("source") != "local"           # cull's, not ours
    r = cullflow.ordered(doc["candidates"], config=cfg, delta=True)
    harness = [x["function"] for x in r["queue"] if x["reach_tier"] == "harness"]
    assert harness[0] == "parse_chunk"
    # nothing new to apply: no second rerank
    assert ranking.refresh() is None


@needs_cull
def test_feedback_rerank_drops_what_triage_confirmed(crc, tmp_path):
    from cc_fuzzer_crc import cullflow
    c, cfg = _campaign(False)
    ranking = cullflow.Ranking(c, cfg, base=SARIF, work=tmp_path / "cull")
    first = ranking.refresh(with_feedback=False)
    assert any(x["function"] == "parse_chunk" for x in first["candidates"])
    export = {"frames": ["parse_chunk @ /src/proj/src/parse.c:121", "parse @ /src/proj/src/parse.c:88"],
              "submittable": True, "status": "confirmed", "stack_hash": "abc",
              "category": "stack-buffer-overflow", "pov_sha256": "x"}
    row = cullflow.feedback_from_triage(c, export)
    assert row["outcome"] == "confirmed"
    doc = ranking.refresh()
    assert doc["counts"]["candidates"] == 5
    assert not any(x["function"] == "parse_chunk" for x in doc["candidates"])


def test_rerank_without_anything_to_apply_is_none(tmp_path):
    from cc_fuzzer_crc import cullflow
    assert cullflow.rerank(SARIF, tmp_path / "o.sarif") is None
    assert cullflow.rerank(SARIF, tmp_path / "o.sarif", feedback=tmp_path / "none.jsonl") is None


@needs_cull
def test_input_hints_reach_the_dictionary_as_exact_bytes(crc, tmp_path):
    """The fixture's hints: text, a quote and backslash, and two binary ones
    (`\\x89PNG` and its other byte order) whose `value` is already escaped."""
    from cc_fuzzer_crc import cullflow
    c, cfg = _campaign(False)
    assert cullflow.run_intake(c, SARIF, config=cfg)
    d = tmp_path / "h.dict"
    r = cullflow.hints(c, d)
    lines = [ln.split("=", 1)[1] for ln in d.read_text().splitlines() if not ln.startswith("#")]
    assert not r["invalid"]
    assert set(lines) == {'"IHDR"', '"\\x89PNG"', '"GNP\\x89"', '"a\\"b\\\\c"'}

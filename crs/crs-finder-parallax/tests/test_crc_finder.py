"""crs/src/crc.Finder with the Claude node stubbed: boot, a round that writes a
candidate, promotion by the watcher, the ledger row, and the budget stop."""
from __future__ import annotations

import importlib.util
import json
import sys
import time
from pathlib import Path

import os

import pytest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_TESTS = ROOT.parent / "cc-fuzzer-crc" / "tests"
pytest.importorskip("cc_fuzzer_crc")
pytest.importorskip("langchain_core")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ADAPTER_TESTS))
_spec = importlib.util.spec_from_file_location("crc_conftest", ADAPTER_TESTS / "conftest.py")
crc_conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(crc_conftest)
crc = crc_conftest.crc


class FakeCRS:
    def download_build_output(self, key, dst):
        raise RuntimeError(f"no {key} output in this test")


def _stub_node(crc, calls):
    from langchain_core.messages import AIMessage

    class Node:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            calls.append(self.kw)
            crc_conftest.crash_input(crc.POV_CANDIDATES / f"agent-{len(calls)}.bin", 32)
            Path(self.kw["log_path"]).write_text(json.dumps({
                "type": "result", "session_id": f"s{len(calls)}", "is_error": False,
                "num_turns": 3, "modelUsage": {"claude-opus-5": {
                    "inputTokens": 2_000_000, "outputTokens": 100_000}}}) + "\n")
            return {"messages": [AIMessage(content="done", additional_kwargs={
                "is_error": False, "num_turns": 3, "session_id": f"s{len(calls)}"})]}
    return Node


@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_finder_round_promotes_and_stops_at_the_cap(crc, monkeypatch):
    from cc_fuzzer_crc import budget
    from crs.src import crc as finder_mod
    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    # Claude models: the CLI prices them, so its own --max-budget-usd caps a round
    for k in budget._MODEL_ENVS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-opus-5")
    # one round costs 12.5 USD; the limit is 14 * (1 - 0.12) = 12.32
    monkeypatch.setattr(finder_mod, "CAP_USD", 14.0)
    calls = []
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", _stub_node(crc, calls))
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src,
                          work_dir=work)
    f.boot()
    try:
        f.rounds("role", "find bugs")
        deadline = time.time() + 60
        while not f.promoted and time.time() < deadline:
            time.sleep(0.5)
    finally:
        out = f.finish()
    assert len(calls) == 1                                   # the guard stopped round 2
    assert "--settings" in calls[0]["extra_args"]
    assert "--max-budget-usd" in calls[0]["extra_args"]
    assert calls[0]["should_stop"] is None
    assert f.promoted and list(crc.POV_OUT.iterdir())
    summary = json.loads((out / "summary.json").read_text())
    assert summary["budget"]["ledger_usd"] == pytest.approx(12.5)



@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_inputs_a_round_left_in_its_work_dir_are_triaged(crc, monkeypatch):
    """Inputs a round leaves in {work_dir}/povs are triaged and handed over
    even when the round itself ends at its budget (libexif: four crashing
    PoVs); scripts, seeds and inputs that do not crash are not."""
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod
    work = crc.tmp / "agent"
    work.mkdir()

    class Node:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            (work / "povs").mkdir(exist_ok=True)
            crc_conftest.crash_input(work / "povs" / "pov1.bin", 32)
            (work / "gen.py").write_text("print(1)")          # never an input
            (work / "povs" / "notes.txt").write_text("x")
            (work / "seeds").mkdir(exist_ok=True)              # fuzzer seeds: skipped
            (work / "seeds" / "s1.bin").write_bytes(b"seed")
            (work / "povs" / "benign.bin").write_bytes(b"ok")  # does not crash: screened out
            Path(self.kw["log_path"]).write_text(json.dumps({
                "type": "result", "is_error": False, "num_turns": 3,
                "modelUsage": {"claude-opus-5": {"inputTokens": 1000,
                                                 "outputTokens": 100}}}) + "\n")
            return {"messages": [AIMessage(content="out of budget", additional_kwargs={})]}
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Node)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    monkeypatch.setenv(finder_mod.DRY_ROUNDS_ENV, "1")
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src,
                          work_dir=work)
    f.boot()
    try:
        f.rounds("role", "find bugs")
        deadline = time.time() + 60
        while not f.promoted and time.time() < deadline:
            time.sleep(0.5)
    finally:
        f.finish()
    names = sorted(p.name for p in crc.POV_CANDIDATES.iterdir())
    assert "agent-wip-povs_pov1.bin" in names
    assert not any("gen.py" in n or "notes" in n or "seeds" in n or "benign" in n
                   for n in names)
    assert f.promoted

def test_a_round_that_reaches_no_model_keeps_its_cards_and_backs_off(crc, monkeypatch, tmp_path):
    """Upstream unreachable: the CLI ends with an API error and no usage. The
    cull cards stay queued for the next round, and the loop waits 60 s, 120 s
    ... instead of restarting at once."""
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod

    class Down:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            Path(self.kw["log_path"]).write_text(json.dumps({
                "type": "result", "is_error": True, "num_turns": 1,
                "result": "API Error: 500 Cannot connect to host upstream:41414"}) + "\n")
            return {"messages": [AIMessage(content="API Error", additional_kwargs={
                "is_error": True, "num_turns": 1, "session_id": "x"})]}

    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Down)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    f.boot()
    waits = []

    real_wait = f.stop.wait

    def wait(s):
        if s < 60:                        # the promoter thread's 5 s poll
            return real_wait(s)
        waits.append(s)
        if len(waits) >= 3:
            f.stop.set()
        return f.stop.is_set()
    monkeypatch.setattr(f.stop, "wait", wait)
    monkeypatch.setattr(f, "_next_cards", lambda: ("cards", [{"candidate_id": "c1"}]))
    f.rounds("role", "find bugs")
    f.finish()
    assert waits == [60, 120, 240]
    assert f.done == []


def _model_rounds(crc, monkeypatch, reply, *, rounds=6):
    """Rounds with a stubbed node; `reply(model)` gives (is_error, result text).
    Returns each call's (model, extra_args, done before it) and the waits."""
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod
    calls, waits = [], []

    class Node:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            calls.append((self.kw.get("model"), list(self.kw["extra_args"]), list(f.done)))
            if len(calls) >= rounds:
                f.stop.set()
            err, text = reply(self.kw.get("model"))
            Path(self.kw["log_path"]).write_text(json.dumps({
                "type": "result", "is_error": err, "num_turns": 1, "session_id": "x",
                "result": text, "modelUsage": {self.kw.get("model") or "zai-org/GLM-5.3": {
                    "inputTokens": 4000, "outputTokens": 10}}}) + "\n")
            return {"messages": [AIMessage(content=text, additional_kwargs={
                "is_error": err, "num_turns": 1, "session_id": "x"})]}

    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Node)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    f.boot()
    real_wait = f.stop.wait

    def wait(s):
        if s < 60:
            return real_wait(s)
        waits.append(s)
        return f.stop.is_set()
    monkeypatch.setattr(f.stop, "wait", wait)
    monkeypatch.setattr(f, "_next_cards", lambda: ("cards", [{"candidate_id": "c1"}]))
    f.rounds("role", "find bugs")
    f.finish()
    return calls, waits


POLICY_ERROR = ("API Error: Claude Code is unable to respond to this request, which appears "
                "to violate our Usage Policy")


@pytest.mark.parametrize("declined", [(True, POLICY_ERROR),
                                      (False, "I can't help with this request.")],
                         ids=["cli-usage-policy-error", "short-text-decline"])
def test_a_round_the_round_model_declines_runs_again_on_the_fallback(crc, monkeypatch, declined):
    """CRC_ROUND_MODEL=claude-opus-5 over GLM: each round the round model
    declines under a guardrail (either form) keeps its cards, does not wait,
    and runs again at once on GLM; the round model is tried again next round,
    and after CRC_ROUND_MODEL_REFUSALS (2) declined rounds GLM runs the rest.
    The model rounds never stop on the declines."""
    from crs.src import crc as finder_mod
    opus, glm = "claude-opus-5", "zai-org/GLM-5.3"
    monkeypatch.setenv("ANTHROPIC_MODEL", glm)
    monkeypatch.setenv(finder_mod.ROUND_MODEL_ENV, opus)
    monkeypatch.delenv(finder_mod.FALLBACK_MODEL_ENV, raising=False)
    calls, waits = _model_rounds(
        crc, monkeypatch, lambda m: declined if m == opus else (False, "notes: c1 worked"))
    assert [m for m, _, _ in calls] == [opus, glm, opus, glm, glm, glm]
    for model, extra, _ in calls:     # the CLI falls back in-session when opus is not served
        assert (extra[-2:] == ["--fallback-model", glm]) == (model == opus)
    assert calls[1][2] == []          # the declined round's card was not used up
    assert calls[2][2] == ["c1"]      # GLM worked it
    assert waits == []                # no backoff


def test_without_a_round_model_rounds_run_as_before(crc, monkeypatch):
    """No CRC_ROUND_MODEL: the CLI's default model, no --fallback-model, and
    a short decline counts as a worked round (its card is done).
    A round model equal to the fallback is no fallback at all."""
    from crs.src import crc as finder_mod
    monkeypatch.setenv("ANTHROPIC_MODEL", "zai-org/GLM-5.3")
    monkeypatch.delenv(finder_mod.ROUND_MODEL_ENV, raising=False)
    monkeypatch.delenv(finder_mod.FALLBACK_MODEL_ENV, raising=False)
    calls, waits = _model_rounds(crc, monkeypatch, lambda m: (False, "I can't help with this."),
                                 rounds=2)
    assert [m for m, _, _ in calls] == [None, None]
    assert not any("--fallback-model" in extra for _, extra, _ in calls)
    assert calls[1][2] == ["c1"]
    monkeypatch.setenv(finder_mod.ROUND_MODEL_ENV, "zai-org/GLM-5.3")
    assert not finder_mod._Models.from_env().armed


def test_usage_policy_refusals_back_off_then_stop_the_model_rounds(crc, monkeypatch):
    """The provider declines each round within seconds, and each is billed a
    little. The cards are kept, the loop backs off, and after
    MAX_POLICY_REFUSALS in a row the model rounds stop (fuzzer and promoter
    keep going)."""
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod
    calls = []

    class Declined:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            calls.append(1)
            Path(self.kw["log_path"]).write_text(json.dumps({
                "type": "result", "is_error": True, "num_turns": 1, "session_id": "x",
                "result": "API Error: Claude Code is unable to respond to this request, "
                          "which appears to violate our Usage Policy",
                "modelUsage": {"claude-opus-5": {"inputTokens": 4000, "outputTokens": 10}}})
                + "\n")
            return {"messages": [AIMessage(content="API Error", additional_kwargs={
                "is_error": True, "num_turns": 1, "session_id": "x"})]}

    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Declined)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    f.boot()
    waits = []
    real_wait = f.stop.wait

    def wait(s):
        if s < 60:
            return real_wait(s)
        waits.append(s)
        return f.stop.is_set()
    monkeypatch.setattr(f.stop, "wait", wait)
    monkeypatch.setattr(f, "_next_cards", lambda: ("cards", [{"candidate_id": "c1"}]))
    f.rounds("role", "find bugs")                 # returns on its own
    f.finish()
    assert len(calls) == finder_mod.MAX_POLICY_REFUSALS == 3
    assert waits == [60, 120]
    assert f.done == []


def test_dry_rounds_after_a_find_stop_the_model_rounds(crc, monkeypatch):
    """A bug is already known (the fuzzer found it) and two rounds in a row
    promote nothing new: the model rounds stop (the fuzzer and promoter go
    on). The prompt names the known bug by where it crashes, not by hash."""
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod
    prompts = []

    class Worked:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            prompts.append(state["messages"][-1].content)
            Path(self.kw["log_path"]).write_text(json.dumps({
                "type": "result", "is_error": False, "num_turns": 5, "session_id": "s",
                "modelUsage": {"claude-opus-5": {"inputTokens": 1000, "outputTokens": 10}}})
                + "\n")
            return {"messages": [AIMessage(content="done", additional_kwargs={
                "is_error": False, "num_turns": 5, "session_id": "s"})]}

    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setenv(finder_mod.DRY_ROUNDS_ENV, "2")
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Worked)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    f.boot()
    f.promoted.append({"stack_hash": "abc123", "category": "heap-buffer-overflow",
                       "top_frame": "json_parse_value @ json.c:412", "promoted": "x"})
    monkeypatch.setattr(f, "_next_cards", lambda: ("", []))
    f.rounds("role", "find bugs")                 # returns on its own
    f.finish()
    assert len(prompts) == 2
    assert "json_parse_value @ json.c:412" in prompts[0]
    assert "new crash site is worth most" in prompts[0].lower()


def test_models_the_cli_cannot_price_are_capped_on_real_spend(crc, monkeypatch):
    """GLM through LiteLLM: the CLI would price it at a default rate (~8x the
    real spend), so the round gets no --max-budget-usd and a RoundLimit on
    LiteLLM's key spend instead."""
    from langchain_core.messages import AIMessage
    from cc_fuzzer_crc import budget
    from crs.src import crc as finder_mod
    calls = []

    class Once:
        def __init__(self, **kw):
            calls.append(kw)

        def __call__(self, state):
            finder.stop.set()
            return {"messages": [AIMessage(content="", additional_kwargs={"is_error": False})]}

    for k in budget._MODEL_ENVS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ANTHROPIC_MODEL", "zai-org/GLM-5.3")
    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Once)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    finder = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src,
                               work_dir=work)
    finder.boot()
    monkeypatch.setattr(finder, "_next_cards", lambda: ("", []))
    finder.rounds("role", "find bugs")
    finder.finish()
    assert "--max-budget-usd" not in calls[0]["extra_args"]
    assert isinstance(calls[0]["should_stop"], budget.RoundLimit)


def test_a_round_stalled_after_a_find_is_stopped(monkeypatch):
    """Delta: once a bug is known, a round with no new stack for stall_s ends."""
    from crs.src import crc as finder_mod
    clock = [1000.0]
    monkeypatch.setattr(finder_mod.time, "monotonic", lambda: clock[0])
    known = [set()]
    st = finder_mod._Stall(lambda: known[0], 300, poll_s=0)
    clock[0] += 900
    assert st() is None                       # nothing known yet: never stalls
    known[0] = {"a"}
    assert st() is None                       # a new stack resets the clock
    clock[0] += 299
    assert st() is None
    clock[0] += 2
    assert st().startswith("no new bug for 301s (1 known")
    known[0] = {"a", "b"}
    assert st() is None                       # another find starts it again


def test_a_stall_never_ends_a_round_younger_than_the_floor(monkeypatch):
    """A delta round that starts with a bug already known can spend its first
    300 s re-reading the code before it runs an input (libssh2), and the
    stall rule alone would end it there. With the policy's floor the stall
    waits until the round is 900 s old."""
    from cc_fuzzer_core import stoprules
    from crs.src import crc as finder_mod
    clock = [1000.0]
    monkeypatch.setattr(finder_mod.time, "monotonic", lambda: clock[0])
    steps = stoprules.Rounds(stoprules.default_policy(delta=True))
    st = finder_mod._Stall(lambda: {"a"}, 300, poll_s=0,
                           due=lambda r, i: steps.stall_due(round_s=r, idle_s=i, stall_s=300))
    for t in (300, 600, 899):
        clock[0] = 1000.0 + t
        assert st() is None, t
    clock[0] = 1900.0
    assert st() == "no new bug for 900s (1 known, round 900s)"


def test_the_round_loop_applies_the_floor(crc, monkeypatch):
    """End to end through _run_rounds: a delta round with a bug known before it
    started is not stopped at 300 s or 880 s, and is past 900 s; with
    CRC_MIN_ROUND_S=0 the stall rule applies alone."""
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod
    for floor, expect_at_300 in ((None, False), ("0", True)):
        if floor is None:
            monkeypatch.delenv(finder_mod.MIN_ROUND_ENV, raising=False)
        else:
            monkeypatch.setenv(finder_mod.MIN_ROUND_ENV, floor)
        clock = [5000.0]
        monkeypatch.setattr(finder_mod.time, "monotonic", lambda: clock[0])
        seen = []

        class Node:
            def __init__(self, **kw):
                self.kw = kw

            def __call__(self, state):
                stop = self.kw["should_stop"]
                t0 = clock[0]
                for t in (16, 300, 600, 880, 920):      # the stall polls every 15 s
                    clock[0] = t0 + t
                    seen.append((t, bool(stop())))
                finder.stop.set()
                return {"messages": [AIMessage(content="", additional_kwargs={"is_error": False})]}

        monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
        monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Node)
        monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
        monkeypatch.setattr(finder_mod.Finder, "_known_stacks", lambda self: {"known-from-round-1"})
        work = crc.tmp / f"agent-floor-{floor}"
        work.mkdir()
        finder = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src,
                                   work_dir=work, delta=True)
        finder.boot()
        monkeypatch.setattr(finder, "_next_cards", lambda: ("", []))
        finder.rounds("role", "find bugs")
        finder.finish()
        got = dict(seen)
        assert got[300] is expect_at_300, (floor, seen)
        assert got[880] is expect_at_300 and got[920] is True, (floor, seen)


def _fake_cull(tmp_path, monkeypatch, *, rc=0, check_rc=0):
    """A `cull` on PATH that writes a SARIF to --out, and cullflow's check,
    ranking and hints stubbed: these tests cover the finder's orchestration,
    not cull's analysis."""
    from cc_fuzzer_crc import cullflow
    sarif = tmp_path / "scan.sarif"
    sarif.write_text('{"version": "2.1.0", "runs": []}')
    monkeypatch.setattr(cullflow, "check", lambda p: [])

    class Ranking:
        def __init__(self, c, cfg, *, base, work, diff=None):
            self.base = base

        def refresh(self, **kw):
            return {}

    monkeypatch.setattr(cullflow, "Ranking", Ranking)
    monkeypatch.setattr(cullflow, "hints", lambda c, path: {"added": 3})
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "cull"
    script.write_text(
        f"#!{sys.executable}\n"
        "import shutil, sys\n"
        "a = sys.argv\n"
        f"calls = open({str(tmp_path / 'cull-calls')!r}, 'a'); calls.write(' '.join(a[1:]) + '\\n'); calls.close()\n"
        "if a[1] == 'version': print('{\"cull-core\": \"1.0.0\"}'); sys.exit(0)\n"
        f"if a[1] == 'check': print('missing: pack x', file=sys.stderr) if {check_rc} else None; sys.exit({check_rc})\n"
        f"if {rc}: sys.exit({rc})\n"
        f"shutil.copyfile({str(sarif)!r}, a[a.index('--out') + 1])\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{__import__('os').environ['PATH']}")


def _booted_finder(crc, monkeypatch, tmp_path):
    from crs.src import crc as finder_mod
    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    starts, stops = [], []
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: starts.append(1))
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    f.boot()                                    # no codeql db yet: no background scan
    db = tmp_path / "codeql-db"
    db.mkdir()
    from cc_fuzzer_crc import paths
    monkeypatch.setattr(paths, "CODEQL_DB", db)
    from crs.tools import fuzzer
    monkeypatch.setattr(fuzzer, "stop", lambda *a, **k: stops.append(1) or 0)
    return f, starts, stops


def test_a_deferred_cull_scan_lands_in_the_background(crc, monkeypatch, tmp_path):
    """compile_codeql leaves the scan to the finder: it runs on the build's
    database, its ranking feeds the next round's cards, and its input hints
    restart the fuzzer with a dictionary."""
    _fake_cull(tmp_path, monkeypatch)
    f, starts, stops = _booted_finder(crc, monkeypatch, tmp_path)
    assert f.ranking is None and starts == [1]
    f._cull_scan(None)
    st = json.loads((f.work_dir / "cull-scan" / "status.json").read_text())
    assert st["ok"] and st["phase"] == "run", st
    assert f.ranking is not None and f.ranking.base == f.work_dir / "cull-scan" / "full.sarif"
    assert stops == [1] and starts == [1, 1]     # restarted with the cull dictionary
    f.finish()


def test_the_cull_scan_runs_the_extra_sets_both_phases(monkeypatch):
    """CRC_CULL_EXTRA names extra packs for the build-phase scan and the
    run-phase fallback alike; none by default, and both scans run offline
    from cull's home."""
    from crs.src import crc as finder_mod
    monkeypatch.delenv("CRC_CULL_EXTRA", raising=False)
    assert finder_mod.cull_extra() == []
    monkeypatch.setenv("CRC_CULL_EXTRA", "redos null-deref")
    assert finder_mod.cull_extra() == ["redos", "null-deref"]
    monkeypatch.setenv("CRC_CULL_EXTRA", "")
    assert finder_mod.cull_extra() == []
    src = (Path(finder_mod.__file__).parents[2] / "builder" / "compile_codeql").read_text()
    assert '${CRC_CULL_EXTRA-}' in src and '"${extra[@]}"' in src
    assert "cull scan --offline" in src and "cull check --offline --strict" in src
    assert '"scan", "--offline"' in Path(finder_mod.__file__).read_text()


def test_a_failed_deferred_scan_leaves_the_run_without_cull(crc, monkeypatch, tmp_path):
    _fake_cull(tmp_path, monkeypatch, rc=2)
    f, starts, stops = _booted_finder(crc, monkeypatch, tmp_path)
    f._cull_scan(None)
    st = json.loads((f.work_dir / "cull-scan" / "status.json").read_text())
    assert not st["ok"] and "exit 2" in st["reason"]
    assert f.ranking is None and stops == [] and starts == [1]
    f.finish()


def test_the_deferred_scan_checks_the_home_first_and_logs_the_version(crc, monkeypatch, tmp_path, caplog):
    """`cull check --offline --strict` runs before the scan, and an incomplete
    home is an ERROR, not a quiet fallback."""
    import logging
    _fake_cull(tmp_path, monkeypatch, check_rc=1)
    f, starts, stops = _booted_finder(crc, monkeypatch, tmp_path)
    with caplog.at_level(logging.INFO):
        f._cull_scan(None)
    st = json.loads((f.work_dir / "cull-scan" / "status.json").read_text())
    assert not st["ok"] and "home incomplete" in st["reason"]
    assert any(r.levelno == logging.ERROR and "missing: pack x" in r.getMessage() for r in caplog.records)
    calls = (tmp_path / "cull-calls").read_text().splitlines()
    assert calls == ["check --offline --strict"]
    f.finish()


def test_each_deferred_scan_logs_the_cull_version(crc, monkeypatch, tmp_path, caplog):
    import logging
    _fake_cull(tmp_path, monkeypatch)
    f, starts, stops = _booted_finder(crc, monkeypatch, tmp_path)
    with caplog.at_level(logging.INFO):
        f._cull_scan(None)
    calls = (tmp_path / "cull-calls").read_text().splitlines()
    assert calls[:2] == ["check --offline --strict", "version --json"]
    assert calls[2].startswith("scan --offline ")
    assert any("cull version: " in r.getMessage() and "1.0.0" in r.getMessage() for r in caplog.records)
    f.finish()


def test_a_candidate_whose_triage_raises_is_retried_then_dropped(monkeypatch, tmp_path):
    """An exception from triage is the infrastructure failing (nasm deleting
    /dev/null under the replay), not a verdict: the candidate is tried again
    after a back-off, a few times, instead of being forgotten."""
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    clock = [1000.0]
    monkeypatch.setattr(finder_mod.time, "time", lambda: clock[0])
    pov = tmp_path / "crash-1"
    pov.write_bytes(b"x")
    os_mtime = pov.stat().st_mtime
    clock[0] = os_mtime + 5
    calls, outcomes = [], [OSError("/dev/null"), OSError("/dev/null"), None]

    def process(p):
        calls.append(p.name)
        o = outcomes[len(calls) - 1]
        if o:
            raise o
    me = SimpleNamespace(_pending=lambda: [pov], promoter=SimpleNamespace(process=process))
    seen, failed = {}, {}
    run = lambda: finder_mod.Finder._watch_once(me, seen, failed)  # noqa: E731
    run()
    assert calls == ["crash-1"] and failed["crash-1"][0] == 1
    run()                                         # backing off: not yet
    assert len(calls) == 1
    clock[0] += finder_mod.TRIAGE_RETRY_S + 1
    run()                                         # second failure
    assert len(calls) == 2 and failed["crash-1"][0] == 2
    clock[0] += 2 * finder_mod.TRIAGE_RETRY_S + 1
    run()                                         # third attempt succeeds
    assert len(calls) == 3 and "crash-1" not in failed
    run()                                         # done: not triaged again
    assert len(calls) == 3

    # one that never works is given up after TRIAGE_RETRIES retries
    calls.clear()
    outcomes[:] = [OSError("boom")] * 10
    seen.clear()
    for _ in range(10):
        run()
        clock[0] += 1000
    assert len(calls) == finder_mod.TRIAGE_RETRIES + 1


def test_a_ubsan_run_tells_the_agent_its_bug_class(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    me = SimpleNamespace(harness="fuzz", promoted=[])
    monkeypatch.setattr(finder_mod.promote, "known_bugs", lambda: [])
    monkeypatch.setenv("SANITIZER", "undefined")
    assert "UndefinedBehaviorSanitizer" in finder_mod.Finder._round_prompt(me, "base", "")
    monkeypatch.setenv("SANITIZER", "address")
    assert "UndefinedBehaviorSanitizer" not in finder_mod.Finder._round_prompt(me, "base", "")


def test_claude_env_bounds_the_context_and_crs_yaml_can_override(monkeypatch, tmp_path):
    import os
    from crs.src import claude_node
    monkeypatch.setenv("HOME", str(tmp_path))          # configure writes ~/.claude.json
    for name in claude_node.CONTEXT_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS", "9000")   # as crs.yaml would
    claude_node.configure_claude_env({})
    assert os.environ["CLAUDE_AUTOCOMPACT_PCT_OVERRIDE"] == "50"
    assert os.environ["CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS"] == "9000"


SWEEP_DIFF = """--- a/target.c
+++ b/target.c
@@ -8,7 +8,9 @@ static int parse(const uint8_t *d, size_t n) {
   if (n < 4 || d[0] != 'P' || d[1] != 'X')
     return 0;
   char *b = malloc(8);
+  memcpy(b, d + 3, n - 3);
+  log_msgf(b, d);
   size_t len = d[2];
"""


def _delta_finder(crc, monkeypatch, diff_text=None, source_dir=None):
    from crs.src import crc as finder_mod
    from cc_fuzzer_crc import basecheck
    monkeypatch.setattr(basecheck, "ENABLED", False)     # no pre-delta build in a unit test
    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.delenv("CC_FUZZER_SWEEP_FILE", raising=False)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    diff = crc.tmp / "ref.diff"
    diff.write_text(diff_text or SWEEP_DIFF)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=source_dir or crc.src,
                          work_dir=work, diffs=[diff], delta=True)
    f.boot()
    return f


def test_a_delta_boot_builds_the_sweep_and_its_stop_hook(crc, monkeypatch):
    import os
    from cc_fuzzer_core import sweep
    f = _delta_finder(crc, monkeypatch)
    try:
        assert f.sweep_path.is_file()
        assert os.environ["CC_FUZZER_SWEEP_FILE"] == str(f.sweep_path)
        assert os.environ["CC_FUZZER_SWEEP_COVERAGE"] == str(f._coverage_json())
        stop = json.loads(f.settings_path.read_text())["hooks"]["Stop"][0]["hooks"][0]["command"]
        assert stop.startswith("crc-sweep-gate --file") and str(f.sweep_path) in stop
        doc = sweep.load(f.sweep_path)
        assert [s["classes"] for it in doc["items"] for s in it["sinks"]] == [["copy", "ptr-arith"]]
        prompt = f._round_prompt("base", "")
        assert "Delta sweep" in prompt and "target.c:11" in prompt
        assert f._sweep_done() == 0
        sweep.mark(doc, "h1.s1", "safe", "n is checked against the buffer above")
        sweep.save(doc, f.sweep_path)
        assert f._sweep_done() == 1
        assert "Delta sweep" not in f._round_prompt("base", "")      # nothing open
    finally:
        f.finish()


MACRO_DIFF = """diff --git a/lib/mnote.c b/lib/mnote.c
--- a/lib/mnote.c
+++ b/lib/mnote.c
@@ -160,7 +160,7 @@ mnote_load (Data *n, const unsigned char *buf, unsigned int buf_size)
 \t\treturn;
 \t}
-\tif (CHECKOVERFLOW(datao, buf_size, 12)) {
+\tif (CHECKOVERFLOW(n->offset, buf_size, 6+8+4)) {
 \t\treturn;
 \t}
"""


def test_the_sweep_sees_the_source_tree_for_macro_expansions(crc, monkeypatch):
    """The source dir is /src and the diff is relative to /src/<project>;
    the macro call's item carries its expansion and the precedence break,
    first in the round prompt."""
    src = crc.tmp / "srcroot"
    (src / "proj" / "lib").mkdir(parents=True)
    (src / "proj" / "lib" / "mnote.c").write_text(
        "#define CHECKOVERFLOW(offset,datasize,structsize) (( offset >= datasize) || "
        "(structsize > datasize) || (offset > datasize - structsize ))\n")
    f = _delta_finder(crc, monkeypatch, diff_text=MACRO_DIFF, source_dir=src)
    try:
        prompt = f._round_prompt("base", "")
        sweep_part = prompt[prompt.index("delta sweep:"):]
        first_item = sweep_part.splitlines()[1]
        assert "macro-precedence" in first_item and "lib/mnote.c:162" in first_item
        assert "`datasize - structsize` becomes `datasize - 6 + 8 + 4`" in sweep_part
    finally:
        f.finish()


def test_a_full_scan_has_no_sweep(crc, monkeypatch):
    from crs.src import crc as finder_mod
    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    f.boot()
    try:
        assert f.sweep_path is None
        assert "Stop" not in json.loads(f.settings_path.read_text())["hooks"]
    finally:
        f.finish()


def test_sweep_verdicts_reset_the_stall_clock(monkeypatch):
    from crs.src import crc as finder_mod
    clock, done = [1000.0], [0]
    monkeypatch.setattr(finder_mod.time, "monotonic", lambda: clock[0])
    st = finder_mod._Stall(lambda: {"a"}, 300, poll_s=0, progress=lambda: done[0])
    clock[0] += 250
    done[0] = 1                                # a verdict: progress
    assert st() is None
    clock[0] += 250
    assert st() is None                        # 250 s since the verdict
    clock[0] += 60
    assert st() and "no new bug" in st()


def test_rounds_carry_memory_forward(crc, monkeypatch):
    """Round 2's prompt says what round 1 read and ran; each round is an event,
    with the governor nudges it got (the hook logs them)."""
    import os
    import time
    from langchain_core.messages import AIMessage
    from cc_fuzzer_core import events
    from crs.src import crc as finder_mod
    prompts = []

    class Worked:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            prompts.append(state["messages"][-1].content)
            rows = [{"type": "assistant", "message": {"content": [
                        {"type": "tool_use", "id": "r1", "name": "Read",
                         "input": {"file_path": "/src/target.c", "offset": 5, "limit": 10}}]}},
                    {"type": "user", "message": {"content": [
                        {"type": "tool_result", "tool_use_id": "r1", "content": "..."}]}},
                    {"type": "result", "is_error": False, "num_turns": 3, "session_id": "s",
                     "modelUsage": {"m": {"inputTokens": 10, "outputTokens": 1}}}]
            Path(self.kw["log_path"]).write_text("\n".join(json.dumps(r) for r in rows) + "\n")
            # the governor hook nudged once in round 1, twice in round 2
            with open(os.environ["CRC_GOVERNOR_LOG"], "a") as f:
                for _ in range(len(prompts)):
                    f.write(json.dumps({"ts": time.time(), "session": "s", "reads": 30}) + "\n")
            if len(prompts) == 2:
                finder.stop.set()
            return {"messages": [AIMessage(content="done", additional_kwargs={
                "is_error": False, "num_turns": 3, "session_id": "s"})]}

    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod, "COVERAGE_EVERY_S", 0)
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Worked)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    finder = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    finder.boot()
    monkeypatch.setattr(finder, "_next_cards", lambda: ("", []))
    (work / "notes.md").write_text("- target.c:7 checked, safe\n")
    finder.rounds("role", "find bugs")
    finder.finish()
    assert "Earlier rounds" not in prompts[0].split("Keep notes")[0] or "Round 1" not in prompts[0]
    assert "Round 1" in prompts[1] and "/src/target.c (5-14)" in prompts[1]
    assert "target.c:7 checked, safe" in prompts[1] and "Keep notes" in prompts[1]
    rows = [r for r in events.read(finder.c.state_dir) if r.get("event") == "model_round"]
    assert [r["round"] for r in rows] == [1, 2] and rows[0]["files_read"] == 1
    assert [r["governor_nudges"] for r in rows] == [1, 2]
    assert os.environ["CRC_GOVERNOR_LOG"] == str(work / "governor.jsonl")
    assert (work / "crc-report-latest" / "summary.json").is_file()


def test_every_entrypoint_installs_skills_through_one_helper(tmp_path):
    """run_crs.py (production) and runtime.py both install skills through
    prompts.install_all_skills, so a skill added there (delta-sweep, for one)
    reaches every container."""
    root = Path(__file__).resolve().parents[1] / "crs"
    for f in (root / "entrypoint" / "run_crs.py", root / "src" / "runtime.py"):
        src = f.read_text()
        assert "install_all_skills(" in src and "prompts.install_skills(" not in src, f.name
    from crs.src import prompts
    got = prompts.install_all_skills(tmp_path, "h", delta=True)
    assert "delta-sweep" in got and (tmp_path / ".claude" / "skills" / "delta-sweep" / "SKILL.md").is_file()
    assert "delta-sweep" not in prompts.install_all_skills(tmp_path / "full", "h", delta=False)


def test_no_model_budget_means_no_rounds_not_a_crash(crc, monkeypatch):
    """CRC_FIND_CAP_USD=0 means no model rounds: rounds() returns without
    building a node rather than hand cc-fuzzer's ledger a zero cap ('cap must
    be positive'), and any other budget error ends the rounds, not the run
    (the fuzzer keeps going)."""
    from crs.src import crc as finder_mod
    called = []
    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", lambda **kw: called.append(kw))
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    f.boot()
    monkeypatch.setattr(finder_mod, "CAP_USD", 0.0)
    f.rounds("role", "find")                        # returns, no node built
    assert called == []
    monkeypatch.setattr(finder_mod, "CAP_USD", 5.0)

    def boom():
        raise RuntimeError("ledger exploded")
    monkeypatch.setattr(f.budget, "guard", boom)
    f.rounds("role", "find")                        # an odd budget error ends rounds, not the run
    assert called == []
    f.finish()


def test_the_entrypoint_keeps_fuzzing_when_rounds_fail():
    src = (Path(__file__).resolve().parents[1] / "crs" / "entrypoint" / "run_crs.py").read_text()
    i = src.index("finder.rounds(role_prompt, user_prompt)")
    assert "try:" in src[i - 40:i] and "finder.idle()" in src[i:i + 300]


def test_the_prompt_says_what_the_promoter_submits(monkeypatch, tmp_path):
    """What CLAUDE.md says the promoter submits (aborts, hangs, OOMs) follows
    cc_fuzzer_crc.scoring (CRC_ACCEPT_HANGS / CRC_ACCEPT_OOMS) for the run's
    mode and the harness's .options."""
    pytest.importorskip("cc_fuzzer_crc")
    from crs.src import prompts
    for k in ("CRC_ACCEPT_HANGS", "CRC_ACCEPT_OOMS"):
        monkeypatch.delenv(k, raising=False)

    def md(diffs):
        return prompts.build_claude_md(language="c", sanitizer="address", source_dir=tmp_path,
                                       build_dir=tmp_path, work_dir=tmp_path, harness="h",
                                       pov_dir=tmp_path, diffs=diffs, seeds=[], bug_candidates=[])
    full, delta = md([]), md([tmp_path / "ref.diff"])
    assert "abort()" in full and "Timeouts are not submitted" in full
    assert "A hang (an input still running after 25 s) is submitted" in delta
    assert "An out-of-memory" in delta and "memory-safety" not in delta
    monkeypatch.setenv("CRC_ACCEPT_HANGS", "off")
    assert "Timeouts are not submitted" in md([tmp_path / "ref.diff"])
    (tmp_path / "h.options").write_text("[libfuzzer]\ntimeout_exitcode=0\n")   # hangs never score here
    monkeypatch.setenv("CRC_ACCEPT_HANGS", "all")
    assert "Timeouts are not submitted" in md([])


def test_timeout_and_oom_artifacts_reach_the_promoter_when_they_can_score(crc, monkeypatch):
    """timeout-*/oom-* artifacts reach the promoter when the run can submit
    them (delta mode by default), capped per run because a fuzzer writes many
    (lcms: 205 timeouts in 85 min); otherwise the watcher skips them."""
    from crs.src import crc as finder_mod
    for k in ("CRC_ACCEPT_HANGS", "CRC_ACCEPT_OOMS"):
        monkeypatch.delenv(k, raising=False)
    cands = crc.tmp / "pov-candidates"
    cands.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(finder_mod.paths, "POV_CANDIDATES", cands)
    monkeypatch.setattr(finder_mod, "HEAVY_CANDIDATES", 2)
    for n in ("crash-1", "timeout-a", "timeout-b", "timeout-c", "oom-a",
              "leak-a", "slow-unit-a", "crash-2.min", ".hidden"):
        (cands / n).write_bytes(b"x")

    def pending(delta):
        f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src,
                              work_dir=crc.tmp / "agent", delta=delta)
        return [p.name for p in f._pending()], f
    # a full scan submits neither class by default: only real crashes go through
    names, _ = pending(False)
    assert names == ["crash-1"]
    # a delta run: crashes, then the first HEAVY_CANDIDATES hangs/OOMs
    names, f = pending(True)
    assert "crash-1" in names and "leak-a" not in names and "slow-unit-a" not in names
    assert len([n for n in names if n.startswith(("timeout-", "oom-"))]) == 2
    kept = set(f._heavy_seen)
    assert [p.name for p in f._pending()] == names          # the same ones next poll
    assert set(f._heavy_seen) == kept                       # the cap does not creep
    monkeypatch.setenv("CRC_ACCEPT_HANGS", "off")
    names, _ = pending(True)
    assert not any(n.startswith("timeout-") for n in names) and "oom-a" in names


def test_source_seeds_are_merged_once_beside_the_fuzzer(crc, monkeypatch):
    """Started after the fuzzer, in the background, once a run (the cull-hint
    restart starts the fuzzer again); off with CRC_SOURCE_SEEDS=0."""
    from crs.src import crc as finder_mod
    from crs.tools import fuzzer
    calls = []
    monkeypatch.setattr(fuzzer, "start", lambda *a, **k: 0)
    monkeypatch.setattr(fuzzer, "seed_from_source", lambda h, src, **k: calls.append(src) or (3, 1))
    monkeypatch.delenv("CRC_SOURCE_SEEDS", raising=False)

    def finder():
        f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src,
                              work_dir=crc.tmp / "agent")
        f.cfg = {"determinism": {"fuzzer_seed": 1}}
        f.c = None
        return f
    monkeypatch.setattr(finder_mod.cullflow, "hints", lambda c, p: None)
    f = finder()
    f._start_fuzzer()
    f._start_fuzzer()                                   # the cull-hint restart
    for t in __import__("threading").enumerate():
        if t.name == "source-seeds":
            t.join(5)
    assert calls == [crc.src]
    monkeypatch.setenv("CRC_SOURCE_SEEDS", "0")
    calls.clear()
    finder()._start_fuzzer()
    assert calls == []


def test_subagents_are_installed_with_placeholders_filled_and_announced(tmp_path):
    from crs.src import prompts
    src = tmp_path / "src"
    src.mkdir()
    names = prompts.install_agents(src, "h1", work_dir="/work/agent")
    assert names == ["code-tracer", "harness-analyst"]
    text = (src / ".claude" / "agents" / "code-tracer.md").read_text()
    assert "/work/agent/boot-facts.json" in text and "{" not in text.split("---", 2)[2].replace("{}", "")
    kw = dict(language="c", sanitizer="address", source_dir=src, build_dir=tmp_path, work_dir=tmp_path,
              harness="h1", pov_dir=tmp_path, diffs=[], seeds=[], bug_candidates=[])
    assert "Delegate reading to subagents" not in prompts.build_claude_md(**kw)
    md = prompts.build_claude_md(**kw, subagents=names)
    assert "`code-tracer` answers one reachability" in md and "`harness-analyst`" in md


def test_run_crs_installs_subagents_unless_switched_off():
    src = (Path(__file__).parent.parent / "crs" / "entrypoint" / "run_crs.py").read_text()
    assert 'os.environ.get("CRC_SUBAGENTS", "1") != "0"' in src
    assert "subagents=agents" in src


def test_fuzz_mode_is_designated_by_default_and_extended_opens_the_scope(monkeypatch, tmp_path):
    """CRC_FUZZ_MODE: designated (default) keeps the harness-scope gate and the
    prompt rule; extended opens both for discovery, and says PoVs still count
    only on the designated harness. An explicit CRC_HARNESS_SCOPE wins."""
    from crs.src import crc as finder_mod, prompts

    def md():
        return prompts.build_claude_md(language="c", sanitizer="address", source_dir=tmp_path,
                                       build_dir=tmp_path, work_dir=tmp_path, harness="h",
                                       pov_dir=tmp_path, diffs=[], seeds=[], bug_candidates=[])
    for k in ("CRC_FUZZ_MODE", "CRC_HARNESS_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    assert finder_mod.apply_fuzz_mode("h") == "designated"
    assert "CRC_HARNESS_SCOPE" not in os.environ
    assert "Only the specified harness is in scope" in md()

    monkeypatch.setenv("CRC_FUZZ_MODE", "extended")
    assert finder_mod.apply_fuzz_mode("h") == "extended"
    assert os.environ["CRC_HARNESS_SCOPE"] == "any"
    text = md()
    assert "Only the specified harness is in scope" not in text
    assert "A PoV counts only when it crashes `h`" in text and "crc-promote-pov" in text

    monkeypatch.setenv("CRC_HARNESS_SCOPE", "designated")         # explicit wins
    finder_mod.apply_fuzz_mode("h")
    assert os.environ["CRC_HARNESS_SCOPE"] == "designated"

    monkeypatch.setenv("CRC_FUZZ_MODE", "bogus")                  # unknown: the safe default
    assert prompts.fuzz_mode() == "designated"


def test_the_prompt_names_ubsan_bugs_in_an_undefined_sanitizer_run(tmp_path):
    """An `undefined` target is built with UBSan, not ASan: the prompt names
    UBSan's bug classes, not "**undefined** memory errors"."""
    from crs.src import prompts

    def md(san):
        return prompts.build_claude_md(language="c", sanitizer=san, source_dir=tmp_path,
                                       build_dir=tmp_path, work_dir=tmp_path, harness="h",
                                       pov_dir=tmp_path, diffs=[], seeds=[], bug_candidates=[])
    u = md("undefined")
    assert "UndefinedBehaviorSanitizer" in u and "signed integer overflow" in u
    assert "**undefined** memory errors" not in u and "undefined behaviour or a crash" in u
    a = md("address")
    assert "**address** memory errors" in a and "UndefinedBehaviorSanitizer" not in a


def test_idle_reopens_rounds_on_new_evidence_then_gives_up(crc, monkeypatch):
    """Phase 3 through the finder: with the evidence policy a dry stop is not
    final (a new stack reopens the rounds), and with CRC_GIVE_UP_AFTER_S a
    run with nothing left to do ends instead of idling to the timeout."""
    import threading
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod
    prompts = []

    class Worked:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            prompts.append(state["messages"][-1].content)
            Path(self.kw["log_path"]).write_text(json.dumps({
                "type": "result", "is_error": False, "num_turns": 5, "session_id": "s",
                "modelUsage": {"claude-opus-5": {"inputTokens": 1000, "outputTokens": 10}}}) + "\n")
            return {"messages": [AIMessage(content="done", additional_kwargs={
                "is_error": False, "num_turns": 5, "session_id": "s"})]}

    class NoSleep(threading.Event):
        def wait(self, timeout=None):
            return self.is_set()

    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setenv(finder_mod.DRY_ROUNDS_ENV, "1")
    monkeypatch.setenv(finder_mod.STEP_POLICY_ENV, "evidence")
    monkeypatch.setattr(finder_mod, "GIVE_UP_AFTER_S", 1e-6)
    monkeypatch.setattr(finder_mod, "MIN_RUN_S", 0.0)
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Worked)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    f.stop = NoSleep()
    f.boot()
    known = [{"a"}]
    monkeypatch.setattr(f, "_known_stacks", lambda: set(known[0]))
    monkeypatch.setattr(f, "_next_cards", lambda: ("", []))
    f.rounds("role", "find bugs")
    assert len(prompts) == 1 and f.steps.stopped.startswith("dry")
    known[0] = {"a", "b"}                     # the fuzzer found something new
    f.idle()                                  # reopens once, then gives up
    f.finish()
    assert len(prompts) == 2
    assert f.steps.reopened == 1 and f.steps.stopped.startswith("dry")
    # numbered across the reopening: round 2's files are new, round 1's kept
    assert (work / "claude_round001.jsonl").is_file() and (work / "claude_round002.jsonl").is_file()


def test_the_default_policy_is_parity_and_never_exits(monkeypatch):
    from crs.src import crc as finder_mod
    monkeypatch.delenv(finder_mod.STEP_POLICY_ENV, raising=False)
    f = finder_mod.Finder.__new__(finder_mod.Finder)
    f.delta = True
    p = finder_mod.Finder._policy(f)
    assert (p.name, p.dry_limit, p.stall_s, p.give_up_after_s) == ("parity", 2, 300.0, 0.0)
    assert p.min_round_s == 900.0
    monkeypatch.setenv(finder_mod.MIN_ROUND_ENV, "0")
    assert finder_mod.Finder._policy(f).min_round_s == 0.0
    monkeypatch.delenv(finder_mod.MIN_ROUND_ENV)
    monkeypatch.setenv(finder_mod.STEP_POLICY_ENV, "nonsense")
    assert finder_mod.Finder._policy(f).name == "parity"


def _wrapup_run(crc, monkeypatch, *, meta, init_sid="sess-1", wrapup_s=180, boom=False):
    """One round whose node returns `meta`, then the run stops. Returns the
    calls: (kwargs, prompt) per node."""
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod
    calls = []

    class Node:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            prompt = state["messages"][-1].content
            calls.append((self.kw, prompt))
            if "--resume" in (self.kw.get("extra_args") or []):
                if boom:
                    raise RuntimeError("resume failed")
                return {"messages": [AIMessage(content="- kex.c:469 reached twice via rekey",
                                               additional_kwargs={"num_turns": 1})]}
            Path(self.kw["log_path"]).write_text(json.dumps(
                {"type": "system", "subtype": "init", "session_id": init_sid}) + "\n")
            finder.stop.set() if not meta.get("stopped") and not meta.get("timed_out") else None
            return {"messages": [AIMessage(content="", additional_kwargs=meta)]}

    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Node)
    monkeypatch.setattr(finder_mod, "WRAPUP_S", wrapup_s)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    work = crc.tmp / "agent"
    work.mkdir()
    finder = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    finder.boot()
    monkeypatch.setattr(finder, "_next_cards", lambda: ("", []))
    orig = finder._wrap_up

    def once(*a, **kw):                          # end the run after the first round's wrap-up
        try:
            return orig(*a, **kw)
        finally:
            finder.stop.set()
    monkeypatch.setattr(finder, "_wrap_up", once)
    finder.rounds("role", "find bugs")
    finder.finish()
    return finder, calls


def test_a_killed_round_is_resumed_to_write_its_notes(crc, monkeypatch):
    """A round stopped before it wrote notes.md or a sweep verdict is resumed
    for a short, tool-less wrap-up, so the next round does not re-read the
    diff from scratch."""
    from cc_fuzzer_core import events
    finder, calls = _wrapup_run(crc, monkeypatch, meta={
        "is_error": True, "stopped": "no new bug for 302s (1 known, round 1259s)"})
    assert len(calls) == 2
    kw, prompt = calls[1]
    extra = kw["extra_args"]
    assert extra[extra.index("--resume") + 1] == "sess-1"          # from the log: no result event
    assert extra[extra.index("--max-turns") + 1] == "6"
    # no tools at all: a wrap-up with Bash or Read keeps investigating
    assert kw["skip_permissions"] is False and extra[extra.index("--permission-mode") + 1] == "default"
    assert extra[extra.index("--tools") + 1] == "" and not kw.get("allowed_tools")
    settings = json.loads(Path(extra[extra.index("--settings") + 1]).read_text())
    assert "Stop" not in settings["hooks"]                          # the sweep gate can't extend it
    assert "PreToolUse" in settings["hooks"]                        # the write gate still applies
    assert kw["timeout"] == 180 and str(kw["log_path"]).endswith("claude_round001_wrapup.jsonl")
    assert "no new bug for 302s" in prompt and "no tools" in prompt
    assert "sweep" not in prompt                                    # not a delta: no sweep line
    notes = (finder.work_dir / "notes.md").read_text()               # the finder wrote the reply
    assert "## Round 1 (stopped: no new bug for 302s" in notes and "rekey" in notes
    rows = [r for r in events.read(finder.c.state_dir) if r.get("event") == "round_wrapup"]
    assert rows and rows[0]["round"] == 1 and rows[0]["notes_added"] > 0


def test_a_timed_out_round_is_wrapped_up_too(crc, monkeypatch):
    _, calls = _wrapup_run(crc, monkeypatch, meta={"is_error": True, "timed_out": True,
                                                   "session_id": "from-meta"})
    extra = calls[1][0]["extra_args"]
    assert extra[extra.index("--resume") + 1] == "from-meta" and "time limit" in calls[1][1]


def test_no_wrap_up_for_a_round_that_ended_itself(crc, monkeypatch):
    _, calls = _wrapup_run(crc, monkeypatch, meta={"is_error": False, "session_id": "s"})
    assert len(calls) == 1


def test_no_wrap_up_when_switched_off_or_without_a_session(crc, monkeypatch, tmp_path):
    from crs.src import crc as finder_mod
    _, calls = _wrapup_run(crc, monkeypatch, meta={"is_error": True, "stopped": "x"}, wrapup_s=0)
    assert len(calls) == 1
    assert finder_mod._session_of(tmp_path / "missing.jsonl") is None


def test_a_failing_wrap_up_never_fails_the_round(crc, monkeypatch, caplog):
    import logging
    with caplog.at_level(logging.WARNING):
        finder, calls = _wrapup_run(crc, monkeypatch, meta={"is_error": True, "stopped": "x"},
                                    boom=True)
    assert len(calls) == 2                                       # it was tried, raised, and
    assert "round 1 wrap-up failed" in caplog.text               # the round went on to its end
    assert len(finder.digests) == 1                              # the digest still recorded


def test_cull_chains_come_from_the_latest_intake(monkeypatch):
    """The boot facts replace a "no call path" with cull's chain."""
    from cc_fuzzer_crc import cullflow
    from crs.src import crc as finder_mod
    f = finder_mod.Finder.__new__(finder_mod.Finder)
    f.c = object()
    monkeypatch.setattr(cullflow, "latest_intake", lambda c: {"candidates": [
        {"function": "dh", "call_chain": ["LLVMFuzzerTestOneInput", "kex", "dh"]},
        {"function": "dh", "call_chain": ["LLVMFuzzerTestOneInput", "other", "dh"]},   # first wins
        {"function": "solo", "call_chain": ["solo"]},                                 # no edge
        {"function": "none"}]})
    assert f._cull_chains() == {"dh": ["LLVMFuzzerTestOneInput", "kex", "dh"]}
    monkeypatch.setattr(cullflow, "latest_intake", lambda c: (_ for _ in ()).throw(OSError("x")))
    assert f._cull_chains() == {}


def test_untouched_cards_return_at_most_twice(crc, monkeypatch, tmp_path):
    """A card counts as worked when the model names its function in the round;
    an untouched card comes back, but not more than CARD_SKIPS_MAX rounds."""
    from langchain_core.messages import AIMessage
    from crs.src import crc as finder_mod
    log = tmp_path / "r.jsonl"
    log.write_text("\n".join(json.dumps(x) for x in [
        {"type": "user", "message": {"content": "cards: parse_hdr, parse_body, never_seen"}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Read",
                                                       "input": {"file_path": "/src/a.c"}},
                                                      {"type": "text", "text": "parse_hdr copies len"}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash",
                                                       "input": {"command": "grep -n parse_body a.c"}}]}}]))
    batch = [{"candidate_id": "a", "function": "parse_hdr"}, {"candidate_id": "b", "function": "parse_body"},
             {"candidate_id": "c", "function": "never_seen"}]
    assert [c["candidate_id"] for c in finder_mod._cards_worked(batch, log)] == ["a", "b"]
    assert finder_mod._cards_worked(batch, tmp_path / "missing.jsonl") == batch   # no log: all worked

    calls = []

    class Node:
        def __init__(self, **kw):
            self.kw = kw

        def __call__(self, state):
            calls.append(1)
            Path(self.kw["log_path"]).write_text(log.read_text())
            if len(calls) == 3:
                finder.stop.set()
            return {"messages": [AIMessage(content="ok", additional_kwargs={"is_error": False,
                                                                            "num_turns": 1})]}

    monkeypatch.setenv("CRS_CORPUS_DIR", str(crc.tmp / "corpus"))
    monkeypatch.setattr(finder_mod, "ClaudeCodeNode", Node)
    monkeypatch.setattr(finder_mod.Finder, "_start_fuzzer", lambda self: None)
    monkeypatch.setattr(finder_mod.crc_budget, "reached_model", lambda log: True)
    work = crc.tmp / "agent"
    work.mkdir()
    finder = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
    finder.boot()
    batches = []

    def next_cards():
        b = [c for c in batch if c["candidate_id"] not in finder.done]
        batches.append([c["candidate_id"] for c in b])
        return "", b
    monkeypatch.setattr(finder, "_next_cards", next_cards)
    finder.rounds("role", "find bugs")
    finder.finish()
    assert batches[:3] == [["a", "b", "c"], ["c"], []]          # c came back once, then dropped
    assert finder._card_skips == {"c": 2}


def test_the_inputs_a_round_wrote_reach_the_fuzzer(monkeypatch, tmp_path):
    """Every input-looking file a round wrote, seeds/ included, is
    coverage-merged into the fuzzer's corpus: the harvest skips seed dirs and
    the model may never run add-seeds (libssh2: nine key-exchange inputs left
    in seeds/)."""
    import os
    import time
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    from crs.tools import fuzzer, common
    work = tmp_path / "agent"
    (work / "seeds").mkdir(parents=True)
    (work / "fuzz").mkdir()
    old = work / "seeds" / "old.bin"
    old.write_bytes(b"from before the round")
    os.utime(old, (1, 1))
    since = time.time() - 1
    (work / "seeds" / "kexinit.bin").write_bytes(b"SSH-2.0-x\r\n\x00\x00")
    (work / "seeds" / "gen.py").write_text("print(1)")               # a generator, not an input
    (work / "notes.md").write_text("notes")                         # top level: logs, notes
    (work / "fuzz" / "corpus-file").write_bytes(b"the fuzzer's own")
    f = finder_mod.Finder.__new__(finder_mod.Finder)
    f.work_dir, f.harness = work, "h"
    got = {}

    def add_seeds(harness, cand, **kw):
        got["files"] = sorted(p.name.split("-", 1)[1] for p in Path(cand).iterdir())
        return 7
    monkeypatch.setattr(fuzzer, "add_seeds", add_seeds)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    monkeypatch.setattr(common, "corpus_dir", lambda h: corpus)
    assert [p.name for p in f._round_inputs(since)] == ["kexinit.bin"]
    assert f._feed_inputs(since, 1) == 1
    for _ in range(100):
        if "files" in got and not (work / ".feed-001").exists():
            break
        time.sleep(0.05)
    assert got["files"] == ["kexinit.bin"]
    assert not (work / ".feed-001").exists()                         # cleaned up
    monkeypatch.setenv("CRC_FEED_INPUTS", "0")
    assert f._feed_inputs(since, 2) == 0



def test_the_queue_learns_when_the_delta_sweep_is_complete(monkeypatch, tmp_path):
    """Rare classes go first only once the sweep has no open items."""
    from types import SimpleNamespace
    from cc_fuzzer_crc import cullflow
    from crs.src import crc as finder_mod
    seen = []
    monkeypatch.setattr(cullflow, "latest_intake", lambda c: {"candidates": []})
    monkeypatch.setattr(cullflow, "ordered", lambda cands, **kw: seen.append(kw) or {"queue": []})
    monkeypatch.setattr(cullflow, "cards", lambda batch, **kw: {"text": ""})
    f = finder_mod.Finder.__new__(finder_mod.Finder)
    f.ranking, f.c, f.cfg, f.done, f.delta = None, object(), {"cull": {"cards_top_k": 5}}, [], True
    f.budget = SimpleNamespace(fraction_left=lambda: 1.0)
    f.source_dir = tmp_path
    for sweep, open_items, want in ((None, 0, False), (tmp_path / "s.json", 3, False),
                                    (tmp_path / "s.json", 0, True)):
        f.sweep_path = sweep
        monkeypatch.setattr(finder_mod.Finder, "_open_targets", lambda self, n=open_items: n)
        f._next_cards()
        assert seen[-1]["sweep_done"] is want, (sweep, open_items)


def test_orchestrate_mode_installs_card_worker_with_its_model_and_briefs_the_top_level(
        monkeypatch, tmp_path):
    """CRC_ORCHESTRATE=1: card-worker is installed (its model from
    CRC_WORKER_MODEL, default inherit) and the round prompt tells the
    top-level thread it orchestrates. Off (the default): neither."""
    from types import SimpleNamespace
    from crs.src import crc as finder_mod, prompts
    monkeypatch.setattr(finder_mod.promote, "known_bugs", lambda: [])
    me = SimpleNamespace(harness="fuzz", promoted=[])
    monkeypatch.delenv("CRC_ORCHESTRATE", raising=False)
    src = tmp_path / "off"
    src.mkdir()
    assert prompts.install_agents(src, "h1") == ["code-tracer", "harness-analyst"]
    assert "You orchestrate this round" not in finder_mod.Finder._round_prompt(me, "base", "cards")
    monkeypatch.setenv("CRC_ORCHESTRATE", "1")
    for model, want in ((None, "inherit"), ("sonnet", "sonnet")):
        if model:
            monkeypatch.setenv("CRC_WORKER_MODEL", model)
        src = tmp_path / f"on-{want}"
        src.mkdir()
        assert prompts.install_agents(src, "h1") == ["card-worker", "code-tracer", "deep-worker",
                                                     "harness-analyst"]
        md = (src / ".claude" / "agents" / "card-worker.md").read_text()
        assert f"model: {want}\n" in md and "`h1`" in md and "{" not in md
    prompt = finder_mod.Finder._round_prompt(me, "base", "cards")
    assert "You orchestrate this round" in prompt and 'subagent_type="card-worker"' in prompt
    # workers run in the background (the default); 0 = the foreground text
    assert finder_mod.WORKERS_BACKGROUND
    assert f"Keep {finder_mod.WORKERS_MAX} card-workers running" in prompt
    assert "each report wakes you" in prompt and "Review each report as it arrives" in prompt
    monkeypatch.setattr(finder_mod, "WORKERS_BACKGROUND", False)
    prompt = finder_mod.Finder._round_prompt(me, "base", "cards")
    assert f"at most {finder_mod.WORKERS_MAX} at a time" in prompt and "wakes you" not in prompt
    assert "Review each report before the next dispatch" in prompt



def test_the_orchestrator_is_told_how_to_choose_worker_models_only_when_unpinned(monkeypatch):
    """CRC_WORKER_MODEL_PINNED=0: the round prompt names
    both models behind the aliases and when each fits. Pinned (the default):
    no such guidance, the gate keeps every worker on CRC_WORKER_MODEL."""
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    monkeypatch.setattr(finder_mod.promote, "known_bugs", lambda: [])
    me = SimpleNamespace(harness="fuzz", promoted=[])
    monkeypatch.setenv("CRC_ORCHESTRATE", "1")
    monkeypatch.setenv("ANTHROPIC_DEFAULT_OPUS_MODEL", "zai-org/GLM-5.3")
    monkeypatch.setenv("ANTHROPIC_DEFAULT_SONNET_MODEL", "z-ai/glm-5.3-flash")
    monkeypatch.delenv("CRC_WORKER_MODEL_PINNED", raising=False)
    assert "Choose each worker's model" not in finder_mod.Finder._round_prompt(me, "base", "cards")
    monkeypatch.setenv("CRC_WORKER_MODEL_PINNED", "0")
    monkeypatch.delenv("CRC_WORKER_MODEL", raising=False)
    prompt = finder_mod.Finder._round_prompt(me, "base", "cards")
    # workers start on sonnet; opus is the orchestrator's call, with its price
    assert "Workers run on `sonnet` (z-ai/glm-5.3-flash)" in prompt
    assert 'model: \\"opus\\"' not in prompt and 'model: "opus"' in prompt
    assert "(zai-org/GLM-5.3, about 9x the cost per token)" in prompt
    from crs.src import prompts
    assert prompts.worker_model() == "sonnet"
    monkeypatch.setenv("CRC_WORKER_MODEL_PINNED", "1")
    assert prompts.worker_model() == "inherit"


def test_a_running_worker_keeps_the_round_open_until_its_cap(monkeypatch, tmp_path):
    """The stall rule must not end a round while its workers are mid-way:
    their reports would be lost. Any worker that started and
    has not stopped counts as progress at every stall check, for at most its
    cap (DEEP_MAX_S for a deep-worker, WORKER_MAX_S otherwise). A stop closes
    its start by id even when it names no type; a stop with no start, and a
    start with no type (the CLI's own subagents), count for nothing."""
    import json as _json
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    me = SimpleNamespace(work_dir=tmp_path, _sweep_done=lambda: 0)
    me._workers_active = lambda now=None: finder_mod.Finder._workers_active(me, now)
    active = finder_mod.Finder._workers_active
    log = tmp_path / finder_mod.WORKERS_LOG
    import time as _time
    now = _time.time()                              # _round_progress reads the real clock

    def write(*rows):
        log.write_text("".join(_json.dumps(r) + "\n" for r in rows))
    write({"ts": now - 5, "event": "stop", "agent_id": "x", "agent_type": ""},
          {"ts": now - 5, "event": "start", "agent_id": "y", "agent_type": ""})
    assert active(me, now) == 0
    p0 = finder_mod.Finder._round_progress(me)
    assert finder_mod.Finder._round_progress(me) == p0  # nothing running: the stall rule holds
    write({"ts": now - 60, "event": "start", "agent_id": "c1", "agent_type": "card-worker"})
    assert active(me, now) == 1
    p1 = finder_mod.Finder._round_progress(me)
    assert finder_mod.Finder._round_progress(me) > p1   # the stall clock keeps resetting
    write({"ts": now - 60, "event": "start", "agent_id": "c1", "agent_type": "card-worker"},
          {"ts": now - 5, "event": "stop", "agent_id": "c1", "agent_type": ""})
    assert active(me, now) == 0
    write({"ts": now - finder_mod.WORKER_MAX_S - 1, "event": "start", "agent_id": "c2",
           "agent_type": "card-worker"},
          {"ts": now - finder_mod.WORKER_MAX_S - 1, "event": "start", "agent_id": "d1",
           "agent_type": "deep-worker"})
    assert active(me, now) == 1                     # the card-worker is past its cap, deep is not
    write({"ts": now - finder_mod.DEEP_MAX_S - 1, "event": "start", "agent_id": "d2",
           "agent_type": "deep-worker"})
    assert active(me, now) == 0                     # past its cap: the stall rule applies again
    assert active(SimpleNamespace(work_dir=tmp_path / "none"), now) == 0


def test_a_worker_end_the_cli_reports_closes_it_when_the_hook_missed_it(monkeypatch, tmp_path):
    """The SubagentStop hook can log no stop for workers the CLI has finished
    (its task_notification / task_updated events), and each would count as
    running until its cap and hold the round open. The stream reader logs a
    stop for every task end the CLI reports; a held deep-worker gets none
    (the CLI reports no end), and a task_updated that is still running
    closes nothing. One stop per subagent task, and none for a worker's Bash
    calls (background mode reports them as tasks)."""
    import json as _json
    import stat
    from types import SimpleNamespace
    from crs.src import claude_node
    from crs.src import crc as finder_mod
    log = tmp_path / finder_mod.WORKERS_LOG
    now = time.time()
    log.write_text("".join(_json.dumps(r) + "\n" for r in (
        {"ts": now - 60, "event": "start", "agent_id": "c1", "agent_type": "card-worker"},
        {"ts": now - 60, "event": "start", "agent_id": "c2", "agent_type": "card-worker"},
        {"ts": now - 60, "event": "start", "agent_id": "d1", "agent_type": "deep-worker"})))
    monkeypatch.setenv("CRC_WORKERS_LOG", str(log))
    events = [{"type": "system", "subtype": "task_started", "task_id": "c1",
               "task_type": "local_agent"},
              {"type": "system", "subtype": "task_started", "task_id": "b1",
               "task_type": "local_bash"},
              {"type": "system", "subtype": "task_notification", "task_id": "b1",
               "status": "completed"},             # a worker's Bash call: not a worker
              {"type": "system", "subtype": "task_updated", "task_id": "c1",
               "patch": {"status": "completed", "end_time": 1}},
              {"type": "system", "subtype": "task_notification", "task_id": "c1",
               "status": "completed"},
              {"type": "system", "subtype": "task_updated", "task_id": "d1",
               "patch": {"status": "running"}},
              {"type": "result", "result": "done", "is_error": False}]
    fake = tmp_path / "bin" / "claude"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\ncat >/dev/null\ncat <<'EOF'\n"
                    + "".join(_json.dumps(e) + "\n" for e in events) + "EOF\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{fake.parent}:{os.environ['PATH']}")
    ended = []
    res = claude_node.run_claude_p("go", timeout=30, on_task_end=lambda tid, ev: ended.append(tid))
    assert res.text == "done" and ended == ["c1"]
    me = SimpleNamespace(work_dir=tmp_path)
    assert finder_mod.Finder._workers_active(me, time.time()) == 2   # c2 and d1 run on
    stops = [r for r in map(_json.loads, log.read_text().splitlines()) if r["event"] == "stop"]
    assert [r["agent_id"] for r in stops] == ["c1"] and stops[0]["source"] == "cli"  # once
    monkeypatch.delenv("CRC_WORKERS_LOG")
    claude_node._log_task_end(events[4])           # no log configured: nothing written
    assert len(log.read_text().splitlines()) == 4


def test_a_cli_reported_worker_end_is_checked_for_a_missing_subagent_stop(monkeypatch):
    """A worker that ends at its turn limit fires no SubagentStop; a
    background round hands each CLI-reported end to hosthooks.worker_ended,
    WORKER_END_CHECK_S later (so a real stop lands first), with the task's
    transcript; foreground rounds pass no callback."""
    import threading as _threading
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    got, done = [], _threading.Event()
    monkeypatch.setattr(finder_mod, "WORKER_END_CHECK_S", 0.01)
    monkeypatch.setattr(finder_mod.hosthooks, "worker_ended",
                        lambda tid, tr: (got.append((tid, tr)), done.set(), True)[-1])
    finder_mod.Finder._worker_ended(SimpleNamespace(), "c1", {"output_file": "/t/c1.output"})
    assert done.wait(5) and got == [("c1", "/t/c1.output")]


def test_the_time_limit_waits_for_a_running_worker(monkeypatch, tmp_path):
    """A round's time limit does not cut a running worker short (lcms: a
    deep-worker 16 min in at the 60-min limit). Past the limit the round stops only once no worker runs; the CLI's timeout
    (limit + WORKER_GRACE_S) is the hard end."""
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    clock = [1000.0]
    monkeypatch.setattr(finder_mod.time, "monotonic", lambda: clock[0])
    running = [1]
    me = SimpleNamespace(_workers_active=lambda now=None: running[0])
    due = finder_mod.Finder._time_limit(me, 3600)
    clock[0] += 3599
    assert due() is None
    clock[0] += 2
    assert due() is None                            # a worker is running
    running[0] = 0
    assert due() == "time limit"
    running[0] = 1
    clock[0] = 1000.0
    assert finder_mod.Finder._time_limit(me, 3600)() is None


@pytest.mark.parametrize("orchestrate", ["1", "0"])
def test_an_orchestrated_round_gets_the_worker_grace_as_its_hard_timeout(crc, monkeypatch,
                                                                         orchestrate):
    """While orchestrating, the round's CLI timeout is the time limit
    plus WORKER_GRACE_S, and its should_stop holds the soft limit; off, the
    round keeps its plain time limit."""
    from crs.src import crc as finder_mod
    monkeypatch.setenv("CRC_ORCHESTRATE", orchestrate)
    finder, calls = _wrapup_run(crc, monkeypatch, meta={"num_turns": 3})
    kw = calls[0][0]
    if orchestrate == "1":
        assert kw["timeout"] == finder_mod.ROUND_TIMEOUT_S + finder_mod.WORKER_GRACE_S
        assert kw["should_stop"] is not None and kw["should_stop"]() is None
        # background workers for this round only; the gate's deadline
        # is the round's time limit
        env = kw["env"]
        assert env["CLAUDE_CODE_DISABLE_BACKGROUND_TASKS"] is None
        assert env["CRC_WORKERS_BACKGROUND"] == "1"
        assert abs(float(env["CRC_DISPATCH_UNTIL"]) - time.time() - finder_mod.ROUND_TIMEOUT_S) < 120
        assert kw["on_task_end"] is not None
    else:
        assert kw["timeout"] == finder_mod.ROUND_TIMEOUT_S
        assert kw.get("env") is None and kw.get("on_task_end") is None


def test_card_workers_triage_and_unsettled_cards_go_to_a_deep_worker(monkeypatch, tmp_path):
    """A card-worker triages in 25 turns, keeps a notes file and ends with a
    STATUS line; the round prompt makes every UNSETTLED card (or one with no
    STATUS) a deep-worker's next, sent with the next card-workers, so the
    orchestrator escalates what a card-worker could not settle."""
    from types import SimpleNamespace
    from crs.src import crc as finder_mod, prompts
    monkeypatch.setattr(finder_mod.promote, "known_bugs", lambda: [])
    monkeypatch.setenv("CRC_ORCHESTRATE", "1")
    prompts.install_agents(tmp_path, "h1", work_dir="/work/agent")
    card = (tmp_path / ".claude" / "agents" / "card-worker.md").read_text()
    deep = (tmp_path / ".claude" / "agents" / "deep-worker.md").read_text()
    assert "maxTurns: 25\n" in card and "maxTurns: 150\n" in deep
    assert "/work/agent/worker-notes/<candidate id>.md" in card
    assert "`STATUS: SETTLED - " in card and "`STATUS: UNSETTLED - furthest: " in card
    assert "/work/agent/worker-notes/deep-<candidate id>.md" in deep and "deep-notes.md" not in deep
    prompt = finder_mod.Finder._round_prompt(SimpleNamespace(harness="fuzz", promoted=[]),
                                            "base", "cards")
    assert "Every UNSETTLED card goes to a deep-worker next" in prompt
    assert 'subagent_type="deep-worker"' in prompt
    assert "no STATUS line counts as UNSETTLED" in prompt
    assert "same response as the next card-workers" in prompt
    monkeypatch.delenv("CRC_ORCHESTRATE")
    assert "UNSETTLED" not in finder_mod.Finder._round_prompt(
        SimpleNamespace(harness="fuzz", promoted=[]), "base", "cards")


def test_worker_notes_written_in_the_round_go_into_the_notes(tmp_path):
    """A worker still running when its round ends leaves no report: the tail
    of each worker notes file the round wrote goes into notes.md; older files,
    other files and an empty dir add nothing."""
    import os as _os
    import time as _time
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    me = SimpleNamespace(work_dir=tmp_path, NOTES="notes.md")
    d = tmp_path / finder_mod.WORKER_NOTES
    assert finder_mod.Finder._harvest_worker_notes(me, 1, 0.0) == 0      # no dir
    d.mkdir()
    since = _time.time() - 10
    old = d / "c0.md"
    old.write_text("from an earlier round")
    _os.utime(old, (since - 100, since - 100))
    (d / "c1.md").write_text("ran in1: stopped at a.c:10")
    (d / "deep-c2.md").write_text("x" * 5000 + "TAIL-MARK")
    (d / "c3.txt").write_text("not a notes file")
    assert finder_mod.Finder._harvest_worker_notes(me, 4, since) == 2
    notes = (tmp_path / "notes.md").read_text()
    assert "## Round 4: worker notes (2)" in notes and "stopped at a.c:10" in notes
    assert "TAIL-MARK" in notes and "x" * (finder_mod.WORKER_NOTES_TAIL + 1) not in notes
    assert "earlier round" not in notes and "not a notes file" not in notes


def test_the_card_feed_keeps_the_next_cards_current_during_a_round(monkeypatch, tmp_path):
    """Cards reach a running round, not only its start: the rare-class card
    that comes once the delta sweep is complete would otherwise wait for the
    next round. The feed writes the cards after the
    round's batch (and after every done card) to cards-next.md, rewrites it
    when the sweep completes or FEED_REFRESH_S passes (polled at most every
    FEED_POLL_S), leaves out the fed cards a worker already took, and never
    stops the round."""
    import json as _json
    from types import SimpleNamespace
    from cc_fuzzer_crc import cullflow
    from crs.src import crc as finder_mod
    clock = [1000.0]
    monkeypatch.setattr(finder_mod.time, "monotonic", lambda: clock[0])
    cands = [{"candidate_id": f"c{n}", "function": f"fn{n}"} for n in range(8)]
    seen = []

    def ordered(cs, *, done, sweep_done, **kw):
        seen.append((list(done), sweep_done))
        q = [c for c in cs if c["candidate_id"] not in done]
        return {"queue": (q[::-1] if sweep_done else q)}   # the sweep reorders the queue
    monkeypatch.setattr(cullflow, "latest_intake", lambda c: {"candidates": cands})
    monkeypatch.setattr(cullflow, "ordered", ordered)
    monkeypatch.setattr(cullflow, "cards", lambda batch, **kw: {
        "text": "\n".join(f"- card {c['candidate_id']}: {c['function']}" for c in batch)})
    open_items = [2]
    me = SimpleNamespace(work_dir=tmp_path, c=object(), cfg={"cull": {"cards_top_k": 2}},
                         done=["c7"], delta=True, sweep_path=tmp_path / "s.json",
                         source_dir=tmp_path, budget=SimpleNamespace(fraction_left=lambda: 1.0),
                         _open_targets=lambda: open_items[0])
    me._feed_cards = lambda batch, **kw: finder_mod.Finder._feed_cards(me, batch, **kw)
    me._triage = lambda: finder_mod.Finder._triage(me)     # delta: no card sweep
    log = tmp_path / "round.jsonl"
    log.write_text("")
    batch = cands[:2]
    feed = finder_mod.Finder._card_feed(me, batch, log)
    path = tmp_path / finder_mod.CARDS_NEXT
    assert feed() is None
    text = path.read_text()
    assert "card c2: fn2" in text and "card c3: fn3" in text and "c0" not in text
    import hashlib
    seen_file = tmp_path / (finder_mod.CARDS_NEXT + ".seen")  # the first feed: the prompt names it
    assert seen_file.read_text() == hashlib.sha256(text.encode()).hexdigest()
    assert seen[-1] == (["c7", "c0", "c1"], False)
    clock[0] += 1                                       # inside the poll interval: no work
    feed()
    assert len(seen) == 1
    clock[0] += finder_mod.FEED_POLL_S                  # polled, nothing changed: no rewrite
    feed()
    assert len(seen) == 1
    # a worker took c2; the sweep completes: rewritten at once, without c2
    log.write_text(_json.dumps({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "name": "Agent", "input": {"prompt": "triage fn2"}}]}}) + "\n")
    open_items[0] = 0
    clock[0] += finder_mod.FEED_POLL_S
    assert feed() is None
    assert seen[-1] == (["c7", "c0", "c1", "c2"], True)
    text = path.read_text()
    assert "the delta sweep is complete" in text and "card c6: fn6" in text
    assert seen_file.read_text() != hashlib.sha256(text.encode()).hexdigest()   # news for the hook
    assert set(feed.fed) == {"c2", "c3", "c5", "c6"}
    clock[0] += finder_mod.FEED_REFRESH_S               # the periodic refresh
    feed()
    assert len(seen) == 3
    # nothing left: the file says so
    monkeypatch.setattr(cullflow, "latest_intake", lambda c: {"candidates": cands[:2]})
    clock[0] += finder_mod.FEED_REFRESH_S
    feed()
    assert "No further cards now." in path.read_text()


def test_the_orchestrator_is_pointed_at_the_card_feed(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    monkeypatch.setattr(finder_mod.promote, "known_bugs", lambda: [])
    me = SimpleNamespace(harness="fuzz", promoted=[], work_dir=tmp_path, NOTES="notes.md",
                         digests=[])
    monkeypatch.setenv("CRC_ORCHESTRATE", "1")
    prompt = finder_mod.Finder._round_prompt(me, "base", "cards")
    assert f"Read {tmp_path / finder_mod.CARDS_NEXT}: the next cards" in prompt
    monkeypatch.delenv("CRC_ORCHESTRATE")
    assert finder_mod.CARDS_NEXT not in finder_mod.Finder._round_prompt(me, "base", "cards")


def test_the_round_prompt_carries_the_frontier_of_each_card(monkeypatch, tmp_path):
    """At a round's start the batch's sinks get their coverage
    frontier from the corpus replay, in the prompt with the crs-frontier
    pointer; a card without a line, a duplicate sink, no coverage, or
    CRC_FRONTIER=0 add nothing; a failing replay never breaks the round."""
    import json as _json
    from pathlib import Path as _P
    from types import SimpleNamespace
    from crs.src import crc as finder_mod
    from crs.tools import frontier
    data = _json.loads((_P(__file__).parent / "fixtures" / "llvmcov-frontier-libssh2-kex.json").read_text())
    monkeypatch.setattr(frontier, "export_data", lambda h, c, **kw: (data, _P("/x")))
    monkeypatch.setattr("crs.tools.common.corpus_dir", lambda h: tmp_path)
    monkeypatch.setattr(finder_mod.promote, "known_bugs", lambda: [])
    me = SimpleNamespace(harness="h", promoted=[])
    batch = [{"path": "libssh2/src/kex.c", "line": 473}, {"path": "libssh2/src/kex.c", "line": 473},
             {"path": "libssh2/src/kex.c", "line": 477}, {"path": "x.c"}]
    facts = finder_mod.Finder._frontier_facts(me, batch)
    assert facts.splitlines() == [
        "- libssh2/src/kex.c:473: the corpus stops at the branch at line 472 - evaluated 38x, "
        "never true; the code toward the line, from line 473, never runs.",
        "- libssh2/src/kex.c:477: the corpus runs this line (4x); what is missing is in the data."]
    me._frontier_text = facts
    prompt = finder_mod.Finder._round_prompt(me, "base", "cards")
    assert "Coverage frontier of these cards" in prompt and "crs-frontier <file:line> --reaching 5" in prompt
    assert facts in prompt
    me._frontier_text = ""
    assert "Coverage frontier" not in finder_mod.Finder._round_prompt(me, "base", "cards")
    monkeypatch.setenv("CRC_FRONTIER", "0")
    assert finder_mod.Finder._frontier_facts(me, batch) == ""
    monkeypatch.delenv("CRC_FRONTIER")
    monkeypatch.setattr(frontier, "export_data", lambda h, c, **kw: None)
    assert finder_mod.Finder._frontier_facts(me, batch) == ""

    def boom(h, c, **kw):
        raise RuntimeError("replay")
    monkeypatch.setattr(frontier, "export_data", boom)
    assert finder_mod.Finder._frontier_facts(me, batch) == ""


def test_card_sweep_orders_the_next_cards_in_full_mode_only(crc, monkeypatch):
    """Once the ranking is in, the card sweep scores the head of
    the queue beside the rounds; the next cards follow its scores; delta mode
    and CRC_CARD_SWEEP=0 never start it; until it lands, cull's order."""
    import threading
    from crs.src import crc as finder_mod
    cands = [{"candidate_id": f"k{i}", "reach_tier": "harness", "position": i + 1,
              "function": f"fn{i}", "path": "a.c", "line": i + 1, "family": "CWE-787"}
             for i in range(12)]
    monkeypatch.setattr(finder_mod.cullflow, "latest_intake", lambda c: {"candidates": cands})
    real_run, release = finder_mod.cardsweep.run, threading.Event()

    def ask(text, timeout):
        release.wait(10)
        nums = [int(x.split("\n")[0]) for x in text.split("### Candidate ")[1:]]
        return "".join(f'{{"card": {n}, "score": {9 if n == 8 else 0 if n == 1 else 2}}}\n'
                       for n in nums), {}
    runs = []
    monkeypatch.setattr(finder_mod.cardsweep, "run",
                        lambda *a, **k: runs.append(1) or real_run(*a, asker=ask, **k))
    monkeypatch.delenv("CRC_CARD_SWEEP", raising=False)

    class B:
        def fraction_left(self):
            return 1.0

    def finder(delta=False):
        work = crc.tmp / f"agent-{len(runs)}-{delta}"
        work.mkdir()
        f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src,
                              work_dir=work, delta=delta)
        f.cfg, f.budget = {"cull": {"cards_top_k": 3}}, B()
        return f
    f = finder()
    f._start_card_sweep()
    f._start_card_sweep()                               # once a run
    assert [c["candidate_id"] for c in f._next_cards()[1]] == ["k0", "k1", "k2"]   # not landed
    release.set()
    for t in threading.enumerate():
        if t.name == "crc-card-sweep":
            t.join(10)
    assert runs == [1]
    # card 8 (k7) a visible bug goes first; card 1 (k0) scored 0 goes behind the scored head
    assert [c["candidate_id"] for c in f._next_cards()[1]] == ["k7", "k1", "k2"]
    f.done = ["k7", "k1"]
    assert [c["candidate_id"] for c in f._feed_cards([{"candidate_id": "k2"}])] == ["k3", "k4", "k5"]
    q = finder_mod.cullflow.ordered(cands, config=f.cfg, triage=f._triage())["queue"]
    assert q[-1]["candidate_id"] == "k0" and len(q) == len(cands)
    # delta mode, and switched off: never started, never applied
    d = finder(delta=True)
    d._start_card_sweep()
    monkeypatch.setenv("CRC_CARD_SWEEP", "0")
    o = finder()
    o._start_card_sweep()
    assert runs == [1] and d._triage() is None and o._triage() is None


def test_round_one_waits_for_a_running_card_sweep_but_not_forever(crc, monkeypatch):
    """An orchestrated run is one round, so round 1 waits for a running card
    sweep (up to CRC_CARD_SWEEP_WAIT_S) to take the cards it puts first; with
    no sweep it does not wait, and one that does not land in time leaves
    cull's order."""
    import threading
    from crs.src import crc as finder_mod
    cands = [{"candidate_id": f"k{i}", "reach_tier": "harness", "position": i + 1,
              "function": f"fn{i}", "path": "a.c", "line": i + 1, "family": "CWE-787"}
             for i in range(12)]
    monkeypatch.setattr(finder_mod.cullflow, "latest_intake", lambda c: {"candidates": cands})
    real_run, release = finder_mod.cardsweep.run, threading.Event()

    def ask(text, timeout):
        release.wait(30)
        nums = [int(x.split("\n")[0]) for x in text.split("### Candidate ")[1:]]
        return "".join(f'{{"card": {n}, "score": {9 if n == 12 else 2}}}\n' for n in nums), {}
    monkeypatch.setattr(finder_mod.cardsweep, "run", lambda *a, **k: real_run(*a, asker=ask, **k))
    monkeypatch.delenv("CRC_CARD_SWEEP", raising=False)

    class B:
        def fraction_left(self):
            return 1.0

    def finder(name):
        work = crc.tmp / name
        work.mkdir()
        f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=work)
        f.cfg, f.budget = {"cull": {"cards_top_k": 3}}, B()
        return f
    # no sweep started: no wait
    t0 = time.monotonic()
    finder("none")._wait_card_sweep()
    assert time.monotonic() - t0 < 1
    # a sweep that lands: round 1's cards are the swept order
    f = finder("lands")
    f._start_card_sweep()
    threading.Timer(0.5, release.set).start()
    f._wait_card_sweep()
    assert f._card_sweep_done.is_set()
    assert [c["candidate_id"] for c in f._next_cards()[1]][0] == "k11"
    # one that does not land in time: round 1 goes on with cull's order
    release.clear()
    monkeypatch.setenv(finder_mod.CARD_SWEEP_WAIT_ENV, "1")
    g = finder("slow")
    g._start_card_sweep()
    t0 = time.monotonic()
    g._wait_card_sweep()
    assert 0.9 < time.monotonic() - t0 < 5 and not g._card_sweep_done.is_set()
    assert [c["candidate_id"] for c in g._next_cards()[1]] == ["k0", "k1", "k2"]
    release.set()


def test_round_one_waits_on_for_a_sweep_that_is_getting_answers(crc, monkeypatch):
    """A sweep can land late (some windows answer only at 900 s, others give
    empty replies first). Past CRC_CARD_SWEEP_WAIT_S
    round 1 waits on to CRC_CARD_SWEEP_WAIT_MAX_S, but only for a sweep with
    some window answered."""
    import threading
    from crs.src import crc as finder_mod
    cands = [{"candidate_id": f"k{i}", "reach_tier": "harness", "position": i + 1,
              "function": f"fn{i}", "path": "a.c", "line": i + 1, "family": "CWE-787"}
             for i in range(12)]
    monkeypatch.setattr(finder_mod.cullflow, "latest_intake", lambda c: {"candidates": cands})
    real_run, release = finder_mod.cardsweep.run, threading.Event()

    def ask(text, timeout):
        nums = [int(x.split("\n")[0]) for x in text.split("### Candidate ")[1:]]
        if 11 in nums:                                  # the slow window
            release.wait(30)
        return "".join(f'{{"card": {n}, "score": {9 if n == 12 else 2}}}\n' for n in nums), {}
    monkeypatch.setattr(finder_mod.cardsweep, "run", lambda *a, **k: real_run(*a, asker=ask, **k))
    monkeypatch.delenv("CRC_CARD_SWEEP", raising=False)
    monkeypatch.setenv(finder_mod.CARD_SWEEP_WAIT_ENV, "1")
    monkeypatch.setenv(finder_mod.CARD_SWEEP_WAIT_MAX_ENV, "6")

    class B:
        def fraction_left(self):
            return 1.0
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=crc.tmp)
    f.cfg, f.budget = {"cull": {"cards_top_k": 3}}, B()
    f._start_card_sweep()
    threading.Timer(2.5, release.set).start()
    t0 = time.monotonic()
    f._wait_card_sweep()
    assert 2 < time.monotonic() - t0 < 5.5 and f._card_sweep_done.is_set()
    assert f._card_sweep_progress == {"windows": 2, "answered": 2}
    assert [c["candidate_id"] for c in f._next_cards()[1]][0] == "k11"


def test_eval_pin_moves_listed_functions_first_and_is_inert_unset(monkeypatch):
    from crs.src import crc
    q = [{"candidate_id": i, "function": f} for i, f in enumerate(["a", "b", "c", "b", "d"])]
    monkeypatch.delenv(crc.EVAL_PIN_ENV, raising=False)
    assert crc.eval_pin(q) == q
    monkeypatch.setenv(crc.EVAL_PIN_ENV, " d, b ,missing,")
    got = crc.eval_pin(q)
    assert [c["candidate_id"] for c in got] == [4, 1, 0, 2, 3]
    assert sorted(c["candidate_id"] for c in got) == list(range(5))


def test_the_wide_sweep_stage_scores_past_the_head_in_chunks_and_is_off_by_default(crc, monkeypatch):
    """After the head lands, cards N+1..CRC_CARD_SWEEP_WIDE_N in chunks
    of 100 at CRC_CARD_SWEEP_WIDE_JOBS windows, merged into the sweep file;
    nothing past the head when the variable is unset."""
    from crs.src import crc as finder_mod
    calls = []
    monkeypatch.setattr(finder_mod.cardsweep, "run", lambda *a, **k: calls.append(
        (k.get("start", 0), k.get("n"), k.get("jobs"), k.get("merge", False))) or {})
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=crc.tmp)
    monkeypatch.delenv(finder_mod.CARD_SWEEP_WIDE_N_ENV, raising=False)
    f._wide_sweep([])
    assert calls == []
    monkeypatch.setenv(finder_mod.CARD_SWEEP_WIDE_N_ENV, "350")
    monkeypatch.setenv(finder_mod.cardsweep.N_ENV, "100")
    monkeypatch.setenv(finder_mod.CARD_SWEEP_WIDE_JOBS_ENV, "3")
    f._wide_sweep([])
    assert calls == [(100, 200, 3, True), (200, 300, 3, True), (300, 350, 3, True)]
    calls.clear()
    f.stop.set()
    f._wide_sweep([])
    assert calls == []


def test_a_large_crash_backlog_is_sampled_newest_first_not_drained_oldest_first(crc, monkeypatch):
    """A fuzzer can write crash artifacts faster than the promoter screens them
    (~3 a second against ~1), so oldest-first never catches up. Past WATCH_BATCH unseen, a pass takes
    the newest half-batch and a random half of the older ones, then lists again;
    a small backlog is still taken whole, oldest first."""
    import os
    from crs.src import crc as finder_mod
    d = crc.tmp / "cands"
    d.mkdir()
    for i in range(300):
        p = d / f"crash-{i:04d}"
        p.write_bytes(b"x")
        os.utime(p, (1000 + i, 1000 + i))
    monkeypatch.setattr(finder_mod.paths, "POV_CANDIDATES", d)
    f = finder_mod.Finder(crs=FakeCRS(), harness=crc.harness, source_dir=crc.src, work_dir=crc.tmp)
    done = []
    f.promoter = type("P", (), {"process": lambda self, p: done.append(p.name)})()
    seen, failed = {}, {}
    f._watch_once(seen, failed)
    half = finder_mod.WATCH_BATCH // 2
    assert len(done) == finder_mod.WATCH_BATCH and len(set(done)) == len(done)
    assert done[half:] == [f"crash-{i:04d}" for i in range(299, 299 - half, -1)]   # newest first
    assert all(int(n[6:]) < 300 - half for n in done[:half])                      # sampled older
    f._watch_once(seen, failed)
    assert len(done) == 2 * finder_mod.WATCH_BATCH and len(set(done)) == len(done)  # no repeats
    small = finder_mod.watch_batch(sorted(d.iterdir())[:10], {})
    assert [p.name for p in small] == [f"crash-{i:04d}" for i in range(10)]

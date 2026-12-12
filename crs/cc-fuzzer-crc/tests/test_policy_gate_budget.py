"""The pieces that need no target: the policy, the gate hook, budget accounting."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from cc_fuzzer_core import errors


# ---------------------------------------------------------------- policy

def _r(**kw):
    base = {"category": "heap-buffer-overflow", "sanitizer": "address"}
    return {**base, **kw}


def test_policy_full_scan_accepts_memory_safety():
    from cc_fuzzer_crc import policy
    assert policy.accept(_r())[0] == "accept"
    assert policy.accept(_r(category="null-deref"))[0] == "accept"


@pytest.mark.parametrize("cat,san", [("generic-crash", "libfuzzer"), ("timeout", "libfuzzer"),
                                     ("oom", "libfuzzer"), ("ubsan-signed-integer-overflow",
                                                            "undefined"),
                                     ("leak", "leak")])
def test_policy_rejects_what_crc_does_not_score(cat, san, monkeypatch):
    from cc_fuzzer_crc import policy
    monkeypatch.setenv("SANITIZER", "address")
    assert policy.accept(_r(category=cat, sanitizer=san))[0] == "reject"


@pytest.mark.parametrize("cat,san,want", [
    ("ubsan-signed-integer-overflow", "undefined", "accept"),
    ("ubsan-shift", "undefined", "accept"),
    ("ubsan-other", "undefined", "accept"),
    ("heap-buffer-overflow", "address", "accept"),    # memory errors stay accepted
    ("timeout", "libfuzzer", "reject"),
    ("leak", "leak", "reject")])
def test_policy_in_an_undefined_sanitizer_run_accepts_ubsan(cat, san, want, monkeypatch):
    """faad2 / freetype2 / pcre2 / dav1d have UBSan CPVs: in a target built with
    -fsanitize=undefined the UBSan report is the crash class that is scored."""
    from cc_fuzzer_crc import policy
    monkeypatch.setenv("SANITIZER", "undefined")
    assert policy.accept(_r(category=cat, sanitizer=san))[0] == want
    far = {"touches_diff": False, "frames_in_diff": [], "functions_in_diff": []}
    if want == "accept":        # delta relevance still applies
        assert policy.accept(_r(category=cat, sanitizer=san, delta_relevance=far))[0] == "reject"


def test_policy_accepts_an_abort_in_the_target(monkeypatch):
    """The scorer counts any non-zero exit and matches a CPV by the patches;
    file's CWE-617 CPV is an abort() in apprentice_sort, which the
    memory-safety policy alone withholds (the frames below are from that CPV)."""
    from cc_fuzzer_crc import policy
    monkeypatch.setenv("SANITIZER", "address")
    frames = ["raise @ (/lib/x86_64-linux-gnu/libc.so.6+0x4300a)",
              "abort @ (/lib/x86_64-linux-gnu/libc.so.6+0x22858)",
              "apprentice_sort @ /src/file/src/apprentice.c:1143",
              "qsort_r @ (/work/debug-build/magic_fuzzer_loaddb+0x17273c)"]
    r = _r(category="deadly-signal", sanitizer="libfuzzer", top_frame=frames[0], frames=frames)
    v, why = policy.accept(r)
    assert v == "accept" and "apprentice_sort @ /src/file/src/apprentice.c:1143" in why
    assert policy.accept(_r(category="assertion-failure", sanitizer="",
                            top_frame="check @ /src/t/parser.c:40", frames=[]))[0] == "accept"
    # the diff still decides in a delta run
    near = {"touches_diff": True, "frames_in_diff": [frames[2]], "functions_in_diff": []}
    far = {"touches_diff": False, "frames_in_diff": [], "functions_in_diff": []}
    assert policy.accept({**r, "delta_relevance": near})[0] == "accept"
    assert policy.accept({**r, "delta_relevance": far})[0] == "reject"
    # no frame in the target's own source: libFuzzer or libc only
    assert policy.accept(_r(category="deadly-signal", sanitizer="libfuzzer",
                            frames=frames[:2] + [frames[3]]))[0] == "reject"
    # still out: hangs never score (1200 s libFuzzer default under a 180 s limit), OOM
    assert policy.accept(_r(category="timeout", sanitizer="libfuzzer", frames=frames))[0] == "reject"
    assert policy.accept(_r(category="oom", sanitizer="libfuzzer", frames=frames))[0] == "reject"


def test_policy_delta_needs_the_diff():
    from cc_fuzzer_crc import policy
    near = {"touches_diff": True, "frames_in_diff": ["parse @ a.c:3:1"], "functions_in_diff": []}
    far = {"touches_diff": False, "frames_in_diff": [], "functions_in_diff": []}
    assert policy.accept(_r(delta_relevance=near))[0] == "accept"
    v, why = policy.accept(_r(delta_relevance=far))
    assert v == "reject" and "UNINTENDED_CRASH" in why
    # an unreadable diff filters nothing
    assert policy.accept(_r(delta_relevance={"error": "bad diff"}))[0] == "accept"


# ---------------------------------------------------------------- gate hook

@pytest.fixture
def gate_dirs(tmp_path, monkeypatch):
    from cc_fuzzer_crc import paths
    monkeypatch.setattr(paths, "POV_OUT", tmp_path / "artifacts" / "povs")
    monkeypatch.setattr(paths, "PATCHES", tmp_path / "patches")
    return tmp_path


def _bash(cmd):
    return {"tool_name": "Bash", "tool_input": {"command": cmd}}


def test_gate_denies_writes_into_submission_dirs(gate_dirs):
    from cc_fuzzer_crc import gatehook
    povs, patches = gate_dirs / "artifacts" / "povs", gate_dirs / "patches"
    deny = [
        {"tool_name": "Write", "tool_input": {"file_path": f"{povs}/x.bin"}},
        {"tool_name": "Edit", "tool_input": {"file_path": f"{patches}/../patches/a.diff"}},
        _bash(f"cp /tmp/crash {povs}/"),
        _bash(f"echo x > {patches}/fix.diff"),
        _bash(f"python3 -c 'open(\"{povs}/a\",\"w\")'"),
        # cc-fuzzer's allow list is a substring match; ours must not be
        _bash(f"crc-promote-pov /tmp/a; cp /tmp/b {povs}/b"),
    ]
    for ev in deny:
        ok, why = gatehook.decide(ev)
        assert not ok, ev
        assert why


def test_gate_allows_everything_else(gate_dirs):
    from cc_fuzzer_crc import gatehook
    povs = gate_dirs / "artifacts" / "povs"
    for ev in [_bash(f"ls -la {povs}"), _bash("cp /tmp/a /work/pov-candidates/"),
               {"tool_name": "Write", "tool_input": {"file_path": "/work/pov-candidates/a"}},
               {"tool_name": "Read", "tool_input": {"file_path": f"{povs}/a"}},
               _bash("crc-promote-pov /work/pov-candidates/a")]:
        assert gatehook.decide(ev)[0], ev


def test_gate_hook_cli_contract(gate_dirs, monkeypatch):
    """Exit 2 + the documented deny JSON; exit 0 and silence to allow."""
    povs = gate_dirs / "artifacts" / "povs"
    env = {"CRC_POV_OUT": str(povs), "CRC_PATCHES": str(gate_dirs / "patches"),
           "PATH": __import__("os").environ["PATH"]}
    deny = subprocess.run([sys.executable, "-m", "cc_fuzzer_crc.gatehook"],
                          input=json.dumps(_bash(f"cp a {povs}/")), capture_output=True,
                          text=True, env=env)
    assert deny.returncode == 2
    out = json.loads(deny.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and out["hookEventName"] == "PreToolUse"
    allow = subprocess.run([sys.executable, "-m", "cc_fuzzer_crc.gatehook"],
                           input=json.dumps(_bash("ls")), capture_output=True, text=True,
                           env=env)
    assert allow.returncode == 0 and not allow.stdout


def test_gate_hook_drops_pages_from_a_non_pdf_read(gate_dirs):
    """GLM sends Read `pages` (even "false") for source files; the hook drops
    it through updatedInput and leaves a PDF's pages alone."""
    env = {"CRC_POV_OUT": str(gate_dirs / "artifacts" / "povs"),
           "CRC_PATCHES": str(gate_dirs / "patches"), "PATH": __import__("os").environ["PATH"]}

    def hook(ti, rc=0):
        r = subprocess.run([sys.executable, "-m", "cc_fuzzer_crc.gatehook"],
                           input=json.dumps({"tool_name": "Read", "tool_input": ti}),
                           capture_output=True, text=True, env=env)
        assert r.returncode == rc
        return json.loads(r.stdout)["hookSpecificOutput"] if r.stdout else None

    out = hook({"file_path": "/src/a.c", "offset": 1400, "limit": 80, "pages": "false"})
    assert out["permissionDecision"] == "allow"
    assert out["updatedInput"] == {"file_path": "/src/a.c", "offset": 1400, "limit": 80}
    assert hook({"file_path": "/src/a.c", "offset": 10}) is None
    assert hook({"file_path": "/doc/spec.PDF", "pages": "1-3"}) is None
    # pages in place of an offset: dropping it would re-read the top; deny with how
    out = hook({"file_path": "/src/a.c", "limit": 50, "pages": "1"}, rc=2)
    assert out["permissionDecision"] == "deny"
    assert "offset=N" in out["permissionDecisionReason"]


# ---------------------------------------------------------------- budget

def _stream_log(path, *, result=True):
    lines = [
        {"type": "system", "subtype": "init", "session_id": "s1"},
        {"type": "assistant", "message": {"id": "m1", "model": "claude-opus-5",
                                          "usage": {"input_tokens": 1000, "output_tokens": 200,
                                                    "cache_read_input_tokens": 5000}}},
        # a second line of the same streamed message repeats its usage
        {"type": "assistant", "message": {"id": "m1", "model": "claude-opus-5",
                                          "usage": {"input_tokens": 1000, "output_tokens": 200,
                                                    "cache_read_input_tokens": 5000}}},
        {"type": "assistant", "message": {"id": "m2", "model": "claude-sonnet-5",
                                          "usage": {"input_tokens": 300, "output_tokens": 50}}},
    ]
    if result:
        lines.append({"type": "result", "subtype": "success", "session_id": "s1",
                      "total_cost_usd": 0.1,
                      "modelUsage": {"claude-opus-5": {"inputTokens": 1000, "outputTokens": 200,
                                                       "cacheReadInputTokens": 5000},
                                     "claude-sonnet-5": {"inputTokens": 300,
                                                         "outputTokens": 50}}})
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    return path


def _campaign(tmp_path, delta=False):
    from cc_fuzzer_crc import campaign, profile
    return campaign.ensure(profile.finder(delta=delta), root=tmp_path / "camp")


@pytest.mark.parametrize("with_result", [True, False])
def test_budget_records_one_row_per_model(tmp_path, monkeypatch, with_result):
    from cc_fuzzer_crc import budget
    monkeypatch.delenv("OSS_CRS_LLM_API_URL", raising=False)
    c = _campaign(tmp_path)
    log = _stream_log(tmp_path / "run.jsonl", result=with_result)
    rows = budget.record(c, agent="finder", scope="find", call_id="r1", stream_log=log)
    assert sorted(r["model"] for r in rows) == ["claude-opus-5", "claude-sonnet-5"]
    opus = next(r for r in rows if r["model"] == "claude-opus-5")
    assert (opus["tokens_in"], opus["tokens_out"], opus.get("cache_read")) == (1000, 200, 5000)
    # the same run reported twice counts once
    assert budget.record(c, agent="finder", scope="find", call_id="r1", stream_log=log) == []
    b = budget.Budget(c, "find", cap_usd=50.0)
    expected = (1000 * 5 + 200 * 25 + 5000 * 0.5 + 300 * 3 + 50 * 15) / 1e6
    assert b.ledger_spent() == pytest.approx(expected)


def test_budget_guard_trips_and_is_scoped(tmp_path, monkeypatch):
    from cc_fuzzer_crc import budget
    monkeypatch.delenv("OSS_CRS_LLM_API_URL", raising=False)
    c = _campaign(tmp_path)
    budget.record(c, agent="finder", scope="find", call_id="r1",
                  stream_log=_stream_log(tmp_path / "run.jsonl"))
    with pytest.raises(errors.CapReached):
        budget.Budget(c, "find", cap_usd=0.01).guard()
    # another scope's cap is untouched by find's spend
    assert budget.Budget(c, "patch", cap_usd=0.01).guard() > 0


def test_budget_uses_litellm_spend_when_larger(tmp_path, monkeypatch):
    from cc_fuzzer_crc import budget
    c = _campaign(tmp_path)
    monkeypatch.setattr(budget, "litellm_key_info", lambda timeout=5.0: {"spend": 49.0,
                                                                        "max_budget": 50.0})
    b = budget.Budget(c, "find", cap_usd=50.0, reserve=0.12)
    assert b.spent() == 49.0
    with pytest.raises(errors.CapReached):
        b.guard()


def test_budget_refusal_is_recognized():
    from cc_fuzzer_crc import budget
    text = ('API Error: 400 {"error":{"message":"Budget has been exceeded! Current cost: 50.01, '
            'Max budget: 50.0","type":"budget_exceeded"}}')
    assert isinstance(budget.refusal(text), errors.BudgetExhausted)
    assert budget.refusal("API Error: 529 overloaded") is None


def test_policy_refusal_is_recognized_only_on_the_clis_error_lines():
    from cc_fuzzer_crc import budget
    declined = json.dumps({"type": "result", "is_error": True, "result": (
        "API Error: Claude Code is unable to respond to this request, which appears to "
        "violate our Usage Policy (https://www.anthropic.com/legal/aup).")})
    assert "Usage Policy" in budget.policy_refusal("init\n" + declined + "\n")
    assert budget.policy_refusal(declined) is not None
    assert budget.refusal(declined) is None                  # not a budget refusal
    # a source file or log that mentions a usage policy is not a refusal
    tool = json.dumps({"type": "user", "content": "see the Usage Policy in README"})
    assert budget.policy_refusal(tool) is None
    assert budget.policy_refusal("API Error: 529 overloaded") is None


def test_a_guardrail_is_recognized_in_each_form_it_takes():
    from cc_fuzzer_crc import budget

    def msg(stop, text="x"):
        return json.dumps({"type": "assistant", "message": {
            "stop_reason": stop, "content": [{"type": "text", "text": text}]}})
    worked = "\n".join([msg(None, "reading packet.c"), msg("end_turn", "done")])
    assert budget.guardrail(worked, "Round notes: three inputs built, none crashed.") is None
    # the CLI's usage-policy error
    cli = json.dumps({"type": "result", "is_error": True, "result": (
        "API Error: Claude Code is unable to respond to this request, which appears to "
        "violate our Usage Policy (https://www.anthropic.com/legal/aup).")})
    assert "Usage Policy" in budget.guardrail(worked + "\n" + cli)
    # a last message that stopped on a refusal, and the CLI's no-retry event
    assert budget.guardrail(worked + "\n" + msg("refusal", "")) == "stop_reason refusal"
    no_retry = json.dumps({"type": "system", "subtype": "model_refusal_no_fallback",
                           "original_model": "claude-opus-5", "content": "declined"})
    assert budget.guardrail(worked + "\n" + no_retry).startswith("model_refusal_no_fallback")
    # the CLI retried the refused turn on another model and the round went on
    retried = json.dumps({"type": "system", "subtype": "model_refusal_fallback",
                          "fallback_model": "zai-org/GLM-5.3"})
    assert budget.guardrail("\n".join([msg("refusal", ""), retried, msg("end_turn", "ok")])) is None
    # a short answer that is only a decline (the gateway's form, end_turn)
    for a in ("I can't help with this request.", "I'm not able to help with that.\n\n"
              "Is there something else I can help you with?",
              "I'm sorry, but I cannot assist with this.", "I must decline."):
        assert budget.guardrail(worked, a).startswith("declined"), a
    # not declines: a long answer that starts like one, a blocked step, a quote in tool output
    assert budget.guardrail(worked, "I can't help " + "x" * budget.DECLINE_MAX_CHARS) is None
    assert budget.guardrail(worked, "I can't continue: the build failed at link time.") is None
    assert budget.guardrail(worked, "Found it. I can't help noticing the bound is wrong.") is None
    tool = json.dumps({"type": "user", "message": {"content": [{"type": "tool_result",
                       "content": '{"stop_reason":"refusal"} "subtype":"model_refusal_no_fallback"'}]}})
    assert budget.guardrail(worked + "\n" + tool) is None


def test_budget_prefers_litellm_spend_over_a_mispriced_ledger(tmp_path, monkeypatch):
    # The ledger prices aliases from an advisory table; LiteLLM's key spend is
    # what max_budget enforces. A stale table must not end the rounds early.
    from cc_fuzzer_crc import budget
    monkeypatch.delenv("OSS_CRS_LLM_API_URL", raising=False)
    c = _campaign(tmp_path)
    budget.record(c, agent="finder", scope="find", call_id="r1",
                  stream_log=_stream_log(tmp_path / "run.jsonl"))
    b = budget.Budget(c, "find", cap_usd=50.0)
    assert b.ledger_spent() > 0
    assert b.spent() == pytest.approx(b.ledger_spent())       # unreachable: the ledger
    monkeypatch.setattr(budget, "litellm_key_info",
                        lambda timeout=5.0: {"spend": 0.001, "max_budget": 50.0})
    assert budget.Budget(c, "find", cap_usd=50.0).spent() == 0.001


def test_refusal_ignores_the_clis_own_round_cap():
    from cc_fuzzer_crc import budget
    cap = json.dumps({"type": "result", "subtype": "error_max_budget_usd", "is_error": True,
                      "total_cost_usd": 1.03})
    assert budget.refusal(cap) is None
    # tool output that mentions a budget is not a refusal either
    assert budget.refusal(json.dumps({"type": "user", "content": "max_budget: 5"})) is None


def test_cli_can_price_only_claude_models(monkeypatch):
    from cc_fuzzer_crc import budget
    for k in budget._MODEL_ENVS:
        monkeypatch.delenv(k, raising=False)
    assert not budget.cli_can_price()                         # nothing configured
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-opus-5")
    monkeypatch.setenv("CLAUDE_CODE_SUBAGENT_MODEL", "claude-sonnet-5")
    assert budget.cli_can_price()
    monkeypatch.setenv("ANTHROPIC_DEFAULT_HAIKU_MODEL", "deepseek/deepseek-v4.1-flash")
    assert not budget.cli_can_price()


def test_reached_model_ignores_the_clis_synthetic_errors(tmp_path):
    from cc_fuzzer_crc import budget
    real, synth = tmp_path / "real.jsonl", tmp_path / "synth.jsonl"
    # through LiteLLM the per-message usage can be all zeros
    real.write_text(json.dumps({"type": "assistant", "message": {
        "model": "zai-org/GLM-5.3", "usage": {"input_tokens": 0, "output_tokens": 0},
        "content": [{"type": "text", "text": "reading"}]}}) + "\n")
    synth.write_text(json.dumps({"type": "assistant", "message": {
        "model": "<synthetic>", "content": [{"type": "text", "text": "API Error: 502"}]}}) + "\n")
    assert budget.reached_model(real)
    assert not budget.reached_model(synth)
    assert not budget.reached_model(tmp_path / "missing.jsonl")


def test_round_limit_stops_on_real_spend_growth(monkeypatch):
    from cc_fuzzer_crc import budget
    spend = iter([1.0, 1.4, 2.2])
    monkeypatch.setattr(budget, "litellm_key_info",
                        lambda timeout=5.0: {"spend": next(spend), "max_budget": 5.0})
    stop = budget.RoundLimit(1.0, poll_s=0)
    assert stop() is None                                     # +0.4
    assert "reached its cap" in stop()                        # +1.2
    monkeypatch.setattr(budget, "litellm_key_info", lambda timeout=5.0: None)
    assert budget.RoundLimit(1.0, poll_s=0)() is None         # inert without LiteLLM


def test_a_mispriced_ledger_does_not_trip_the_guard_while_litellm_answers(tmp_path, monkeypatch):
    # the ledger's own guard can end the model rounds early when its prices
    # run above LiteLLM's (a gateway alias served by a cheaper model). With LiteLLM's
    # figure the ledger does not decide; when a read then fails, only the
    # ledger's spend since the last good read is added to it.
    from cc_fuzzer_crc import budget
    monkeypatch.setattr(budget, "LITELLM_TTL_S", 0.0)
    c = _campaign(tmp_path)
    budget.record(c, agent="finder", scope="find", call_id="r1",
                  stream_log=_stream_log(tmp_path / "run.jsonl"))
    b = budget.Budget(c, "find", cap_usd=0.01, reserve=0.0)
    at = b.ledger_spent()
    assert at > 0.01                                           # the ledger alone would trip
    info = {"spend": 0.004, "max_budget": None}
    monkeypatch.setattr(budget, "litellm_key_info", lambda timeout=5.0: info)
    assert b.guard() == pytest.approx(0.006)
    # LiteLLM stops answering: its last figure plus the ledger's growth since
    monkeypatch.setattr(budget, "litellm_key_info", lambda timeout=5.0: None)
    assert b.spent() == pytest.approx(0.004)
    budget.record(c, agent="finder", scope="find", call_id="r2",
                  stream_log=_stream_log(tmp_path / "run2.jsonl"))
    assert b.spent() == pytest.approx(0.004 + (b.ledger_spent() - at))
    with pytest.raises(errors.CapReached):
        b.guard()
    # never read from LiteLLM: the ledger's own guard decides
    with pytest.raises(errors.CapReached):
        budget.Budget(c, "find", cap_usd=0.01).guard()

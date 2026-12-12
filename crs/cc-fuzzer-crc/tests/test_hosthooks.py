"""The CRS's Claude Code hook adapters (cc_fuzzer_crc.hosthooks) and their wiring."""
from __future__ import annotations

import json
import subprocess
import sys

from cc_fuzzer_crc import gatehook


def _run(script, ev, *args, env=None):
    import os
    return subprocess.run([sys.executable, "-c", f"from cc_fuzzer_crc import hosthooks; "
                           f"raise SystemExit(hosthooks.{script}({list(args)!r}))"],
                          input=json.dumps(ev), capture_output=True, text=True,
                          env={**os.environ, **(env or {})})


def test_settings_install_the_dedup_pair_and_stop_hooks():
    doc = gatehook.settings(stop_commands=["crc-sweep-gate --file /x.json"])
    pre = doc["hooks"]["PreToolUse"]
    assert pre[0]["hooks"][0]["command"] == "crc-gate-hook"
    assert {"matcher": "Read|Bash", "hooks": [{"type": "command", "command": "crc-dedup-hook",
                                               "timeout": 10}]} in pre
    assert doc["hooks"]["PostToolBatch"][0]["hooks"][0]["command"] == "crc-dedup-hook"
    assert doc["hooks"]["Stop"][0]["hooks"][0]["command"] == "crc-sweep-gate --file /x.json"
    assert "PostToolBatch" not in gatehook.settings(dedup_command=None)["hooks"]


def test_dedup_hook_denies_the_second_copy(tmp_path):
    env = {"CC_FUZZER_HOOK_STATE": str(tmp_path)}
    ev = {"hook_event_name": "PreToolUse", "session_id": "s", "prompt_id": "p",
          "tool_name": "Bash", "tool_input": {"command": "./run"}}
    assert _run("dedup_main", {**ev, "tool_use_id": "1"}, env=env).stdout == ""
    out = json.loads(_run("dedup_main", {**ev, "tool_use_id": "2"}, env=env).stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    _run("dedup_main", {"hook_event_name": "PostToolBatch", "session_id": "s"}, env=env)
    assert _run("dedup_main", {**ev, "tool_use_id": "3"}, env=env).stdout == ""
    bad = subprocess.run([sys.executable, "-c", "from cc_fuzzer_crc import hosthooks; "
                          "raise SystemExit(hosthooks.dedup_main())"], input="garbage",
                         capture_output=True, text=True)
    assert (bad.returncode, bad.stdout) == (0, "")


def test_sweep_gate_blocks_on_open_items(tmp_path):
    from cc_fuzzer_core import sweep
    f = tmp_path / "sweep.json"
    sweep.save(sweep.build("--- a/x.c\n+++ b/x.c\n@@ -1,1 +1,2 @@\n x\n+  memcpy(a, b, n);\n"), f)
    out = json.loads(_run("sweep_gate_main", {"stop_hook_active": False}, "--file", str(f)).stdout)
    assert out["decision"] == "block" and "memcpy" in out["reason"]
    # continuing for the hook, no progress: the round may end
    assert _run("sweep_gate_main", {"stop_hook_active": True}, "--file", str(f)).stdout == ""
    assert _run("sweep_gate_main", {}, "--file", str(tmp_path / "none.json")).stdout == ""
    # a new round (session) gets its own blocks, after the old one spent them
    for _ in range(3):
        _run("sweep_gate_main", {"stop_hook_active": False, "session_id": "r1"}, "--file", str(f))
    assert _run("sweep_gate_main", {"session_id": "r1"}, "--file", str(f)).stdout == ""
    assert json.loads(_run("sweep_gate_main", {"session_id": "r2"}, "--file", str(f)).stdout)["decision"] == "block"


def test_the_governor_is_the_finders_alone_and_nudges_through_post_tool_batch(tmp_path):
    """Finder rounds get it (gatehook.settings(governor=True)); the patcher,
    which reads and edits code by design, does not."""
    doc = gatehook.settings(governor=True)
    cmds = [h["command"] for h in doc["hooks"]["PostToolBatch"][0]["hooks"]]
    assert cmds == ["crc-dedup-hook", "crc-governor-hook"]
    assert "crc-governor-hook" not in json.dumps(gatehook.settings())
    env = {"CC_FUZZER_HOOK_STATE": str(tmp_path), "CRC_GOVERNOR_READS": "3",
           "CRC_HARNESS": "magic_fuzzer_loaddb"}
    read = {"tool_name": "Read", "tool_input": {"file_path": "/src/a.c"}}
    ev = {"hook_event_name": "PostToolBatch", "session_id": "g", "tool_calls": [read, read]}
    assert _run("governor_main", ev, env=env).stdout == ""
    out = json.loads(_run("governor_main", {**ev, "tool_calls": [read]}, env=env).stdout)
    hs = out["hookSpecificOutput"]
    assert hs["hookEventName"] == "PostToolBatch" and "crc-promote-pov <file>" in hs["additionalContext"]
    # running the harness itself (named by CRC_HARNESS) resets the streak
    run = {"tool_name": "Bash", "tool_input": {"command": "/out/magic_fuzzer_loaddb /tmp/in"}}
    _run("governor_main", {**ev, "tool_calls": [run]}, env=env)
    assert _run("governor_main", {**ev, "tool_calls": [read, read]}, env=env).stdout == ""
    off = {**env, "CRC_GOVERNOR_READS": "0"}
    assert _run("governor_main", {**ev, "session_id": "h", "tool_calls": [read] * 9}, env=off).stdout == ""
    bad = subprocess.run([sys.executable, "-c", "from cc_fuzzer_crc import hosthooks; "
                          "raise SystemExit(hosthooks.governor_main())"], input="garbage",
                         capture_output=True, text=True)
    assert (bad.returncode, bad.stdout) == (0, "")


def test_each_nudge_is_logged_for_the_finder(tmp_path):
    """Claude Code keeps a PostToolBatch hook's additionalContext out of the
    stream log; without the governor log no run shows whether it fired."""
    log = tmp_path / "governor.jsonl"
    env = {"CC_FUZZER_HOOK_STATE": str(tmp_path), "CRC_GOVERNOR_READS": "2", "CRC_GOVERNOR_LOG": str(log)}
    read = {"tool_name": "Read", "tool_input": {"file_path": "/src/a.c"}}
    ev = {"hook_event_name": "PostToolBatch", "session_id": "g"}
    _run("governor_main", {**ev, "tool_calls": [read]}, env=env)
    assert not log.exists()                                    # no nudge, no line
    _run("governor_main", {**ev, "tool_calls": [read]}, env=env)
    _run("governor_main", {**ev, "tool_calls": [read, read]}, env=env)
    rows = [json.loads(l) for l in log.read_text().splitlines()]
    assert [(r["session"], r["reads"]) for r in rows] == [("g", 2), ("g", 4)]
    # no log path: the nudge still goes out
    del env["CRC_GOVERNOR_LOG"]
    out = _run("governor_main", {**ev, "session_id": "h", "tool_calls": [read, read]}, env=env).stdout
    assert "additionalContext" in out


def _decision(proc):
    out = proc.stdout.strip()
    return json.loads(out)["hookSpecificOutput"] if out else None


def test_the_orchestrate_gate_refuses_work_on_the_top_level_only(tmp_path):
    """CRC_ORCHESTRATE: the round's top-level thread dispatches; Bash, Write
    and Edit there are refused with a pointer to card-worker. A subagent's
    calls carry agent_id and always pass; Read/Grep/Glob/Agent pass at the
    top; the orchestrator's own notes file is writable; a payload it cannot
    read is let through."""
    notes = str(tmp_path / "notes.md")
    env = {"CRC_ORCHESTRATOR_WRITABLE": notes}
    for tool in ("Bash", "Write", "Edit", "NotebookEdit"):
        d = _decision(_run("orchestrate_gate_main", {"tool_name": tool, "tool_input": {}}, env=env))
        assert d["permissionDecision"] == "deny" and "card-worker" in d["permissionDecisionReason"]
    for tool in ("Read", "Grep", "Glob", "Agent", "Task", "TodoWrite"):
        assert _decision(_run("orchestrate_gate_main", {"tool_name": tool}, env=env)) is None
    assert _decision(_run("orchestrate_gate_main", {"tool_name": "Bash", "agent_id": "a1"},
                          env=env)) is None
    assert _decision(_run("orchestrate_gate_main", {"tool_name": "Write",
                                                    "tool_input": {"file_path": notes}}, env=env)) is None
    assert _decision(_run("orchestrate_gate_main", {"tool_name": "Write", "tool_input": {
        "file_path": str(tmp_path / "x.bin")}}, env=env))["permissionDecision"] == "deny"
    p = subprocess.run([sys.executable, "-c", "from cc_fuzzer_crc import hosthooks; "
                        "raise SystemExit(hosthooks.orchestrate_gate_main())"],
                       input="not json", capture_output=True, text=True)
    assert p.returncode == 0 and not p.stdout.strip()


def test_every_subagent_is_told_what_its_report_holds():
    d = _decision(_run("worker_brief_main", {"agent_type": "card-worker"}))
    assert d["hookEventName"] == "SubagentStart"
    for part in ("Verdict:", "Evidence:", "Inputs:", "Crashes:", "where that condition is set"):
        assert part in d["additionalContext"]


def test_orchestrate_settings_add_the_gate_first_and_the_brief_and_nothing_by_default():
    on = gatehook.settings(orchestrate=True)["hooks"]
    assert on["PreToolUse"][0] == {"matcher": "*", "hooks": [
        {"type": "command", "command": "crc-orchestrate-gate", "timeout": 200}]}
    assert on["SubagentStart"][0]["hooks"][0]["command"] == "crc-worker-brief"
    off = gatehook.settings()["hooks"]
    assert "SubagentStart" not in off
    assert all(h["command"] != "crc-orchestrate-gate" for m in off["PreToolUse"] for h in m["hooks"])


def test_the_governor_leaves_the_orchestrator_alone(tmp_path):
    calls = [{"tool_name": "Read", "tool_input": {"file_path": f"/src/f{i}.c"}} for i in range(40)]
    env = {"CRC_ORCHESTRATE": "1", "CRC_GOVERNOR_READS": "5"}
    top = _run("governor_main", {"session_id": "s-orc", "tool_calls": calls}, env=env)
    assert not top.stdout.strip()
    worker = _run("governor_main", {"session_id": "s-orc2", "agent_id": "w1", "tool_calls": calls},
                  env=env)
    assert "PostToolBatch" in worker.stdout


def test_a_dispatch_keeps_the_configured_worker_model_unless_unpinned(tmp_path):
    """The Agent tool takes a per-call model that beats card-worker's own.
    Pinned (the default) the gate drops it, so a run stays on one worker model;
    CRC_WORKER_MODEL_PINNED=0 passes it. Every dispatch is logged."""
    log = tmp_path / "orchestrate.jsonl"
    ev = {"tool_name": "Agent", "session_id": "s", "tool_input": {
        "subagent_type": "card-worker", "prompt": "card c1", "model": "opus"}}
    d = _decision(_run("orchestrate_gate_main", ev, env={"CRC_ORCHESTRATE_LOG": str(log)}))
    assert d["permissionDecision"] == "allow" and "model" not in d["updatedInput"]
    assert d["updatedInput"]["subagent_type"] == "card-worker"
    assert _decision(_run("orchestrate_gate_main", ev, env={
        "CRC_ORCHESTRATE_LOG": str(log), "CRC_WORKER_MODEL_PINNED": "0"})) is None
    plain = {"tool_name": "Task", "tool_input": {"subagent_type": "code-tracer", "prompt": "q"}}
    assert _decision(_run("orchestrate_gate_main", plain, env={"CRC_ORCHESTRATE_LOG": str(log)})) is None
    rows = [json.loads(l) for l in log.read_text().splitlines()]
    assert [(r["subagent_type"], r["model_asked"], r["model_stripped"]) for r in rows] == [
        ("card-worker", "opus", True), ("card-worker", "opus", False), ("code-tracer", None, False)]


def test_worker_start_and_stop_are_logged_for_round_protection(tmp_path):
    """crc-worker-brief (SubagentStart) and crc-worker-stop (SubagentStop) each
    write one line to $CRC_WORKERS_LOG; the brief still answers with its
    report shape, and the stop hook never blocks."""
    log = tmp_path / "workers.jsonl"
    env = {"CRC_WORKERS_LOG": str(log), "CRC_DEEP_MIN_S": "0"}     # no persistence hold here
    d = _decision(_run("worker_brief_main", {"agent_id": "a1", "agent_type": "deep-worker"}, env=env))
    assert d["hookEventName"] == "SubagentStart" and "Verdict:" in d["additionalContext"]
    stop = _run("worker_stop_main", {"agent_id": "a1", "agent_type": "deep-worker"}, env=env)
    assert stop.returncode == 0 and not stop.stdout.strip()
    rows = [json.loads(l) for l in log.read_text().splitlines()]
    assert [(r["event"], r["agent_id"], r["agent_type"]) for r in rows] == [
        ("start", "a1", "deep-worker"), ("stop", "a1", "deep-worker")]
    assert gatehook.settings(orchestrate=True)["hooks"]["SubagentStop"][0]["hooks"][0]["command"] \
        == "crc-worker-stop"
    assert "SubagentStop" not in gatehook.settings()["hooks"]


def test_a_card_worker_report_that_is_not_settled_brings_back_the_escalation_rule(tmp_path):
    """A card-worker report with no STATUS line must still reach a
    deep-worker. crc-escalate (PostToolUse on Agent/Task, top level) answers
    a card-worker report that is UNSETTLED or has no STATUS with the rule as
    context, and logs it; SETTLED, other worker types, a subagent's own
    dispatch and bad input pass silently."""
    log = tmp_path / "orchestrate.jsonl"
    env = {"CRC_ORCHESTRATE_LOG": str(log)}

    def ev(report, kind="card-worker", **kw):
        return dict({"session_id": "s1", "tool_name": "Agent",
                     "tool_input": {"subagent_type": kind, "prompt": "card c1"},
                     "tool_response": report}, **kw)
    shapes = ("Verdict: open\nSTATUS: UNSETTLED - furthest: a.c:10; next: x",
              {"content": [{"type": "text", "text": "Verdict: open"}]},
              [{"type": "text", "text": "STATUS: SETTLED - safe"},
               {"type": "text", "text": "later: STATUS: UNSETTLED - furthest: b.c:2"}])
    for report, why in zip(shapes, ("says UNSETTLED", "no STATUS line", "says UNSETTLED")):
        d = _decision(_run("escalate_main", ev(report), env=env))
        assert d["hookEventName"] == "PostToolUse", report
        assert why in d["additionalContext"]
        assert 'Agent(subagent_type="deep-worker")' in d["additionalContext"]
    for quiet in (ev("Verdict: safe\nSTATUS: SETTLED - safe: bound at a.c:9"),
                  ev({"content": [{"type": "text", "text": "x"}]}, kind="deep-worker"),
                  ev("Verdict: open", agent_id="w1"),
                  dict(ev("Verdict: open"), tool_name="Read")):
        r = _run("escalate_main", quiet, env=env)
        assert r.returncode == 0 and not r.stdout.strip(), quiet
    r = subprocess.run([sys.executable, "-c", "import sys; from cc_fuzzer_crc.hosthooks import "
                        "escalate_main; sys.exit(escalate_main())"], input="not json",
                       capture_output=True, text=True)
    assert r.returncode == 0 and not r.stdout.strip()
    rows = [json.loads(l) for l in log.read_text().splitlines()]
    assert [r["status"] for r in rows] == ["UNSETTLED", None, "UNSETTLED"]
    assert all(r["event"] == "escalation_due" for r in rows)
    post = gatehook.settings(orchestrate=True)["hooks"]["PostToolUse"]
    assert post == [{"matcher": "Agent|Task", "hooks": [
        {"type": "command", "command": "crc-escalate", "timeout": 10}]}]
    assert "PostToolUse" not in gatehook.settings()["hooks"]


def test_the_worker_brief_asks_for_the_status_line():
    """The brief is the last word a worker gets on its report's shape, so it
    asks for the STATUS line as well as the Verdict: without it in the brief,
    card-worker.md's STATUS line is dropped from some reports."""
    from cc_fuzzer_crc import hosthooks
    assert "`STATUS: SETTLED - <verdict>`" in hosthooks.WORKER_BRIEF
    assert "`STATUS: UNSETTLED - furthest: " in hosthooks.WORKER_BRIEF


def test_crc_escalate_brings_the_card_feed_once_when_it_changes(tmp_path):
    """Told only where the feed file is, the orchestrator reads it in about 1
    of 6 replies. After any worker's result crc-escalate adds the feed's text
    when it changed since last announced (its .seen hash; the finder marks
    the round's first feed), once; together with the escalation rule when
    both apply; never an empty feed."""
    import hashlib
    feed = tmp_path / "cards-next.md"
    env = {"CRC_CARDS_NEXT": str(feed)}
    first = "# The next cards\n\n- card c2: fn2\n"
    feed.write_text(first)
    (tmp_path / "cards-next.md.seen").write_text(hashlib.sha256(first.encode()).hexdigest())

    def ev(report, kind="card-worker"):
        return {"tool_name": "Agent", "tool_input": {"subagent_type": kind},
                "tool_response": report}
    settled = ev("STATUS: SETTLED - safe")
    r = _run("escalate_main", settled, env=env)
    assert not r.stdout.strip()                        # the first feed: the prompt names it
    feed.write_text("# The next cards (the delta sweep is complete)\n\n- card c9: rare\n")
    d = _decision(_run("escalate_main", ev("x", kind="deep-worker"), env=env))
    assert "card feed has new cards" in d["additionalContext"] and "c9: rare" in d["additionalContext"]
    assert not _run("escalate_main", settled, env=env).stdout.strip()     # once
    feed.write_text("# The next cards\n\n- card c10: more\n")
    d = _decision(_run("escalate_main", ev("STATUS: UNSETTLED - furthest: a.c:1"), env=env))
    assert "not SETTLED" in d["additionalContext"] and "c10: more" in d["additionalContext"]
    feed.write_text("# The next cards\n\nNo further cards now.\n")
    assert not _run("escalate_main", settled, env=env).stdout.strip()
    assert not _run("escalate_main", settled, env={}).stdout.strip()      # no feed configured


def test_an_unsettled_card_holds_card_worker_dispatches_until_a_deep_worker_takes_it(tmp_path):
    """Left alone, the orchestrator re-sends unsettled cards to card-workers
    instead of a deep-worker. crc-escalate puts the card in $CRC_ESCALATIONS;
    the gate then refuses card-worker dispatches (naming the card) while it
    waits and fewer than two deep-workers run, at most twice per card; a
    deep-worker dispatch takes the oldest waiting card."""
    pend, workers = tmp_path / "escalations.json", tmp_path / "workers.jsonl"
    env = {"CRC_ESCALATIONS": str(pend), "CRC_WORKERS_LOG": str(workers)}

    def dispatch(kind):
        return _run("orchestrate_gate_main", {"tool_name": "Agent", "tool_input": {
            "subagent_type": kind, "description": "d", "prompt": "p"}}, env=env)

    def denied(proc):
        out = proc.stdout.strip()
        return bool(out) and json.loads(out)["hookSpecificOutput"].get("permissionDecision") == "deny"
    assert not denied(dispatch("card-worker"))               # nothing waits
    _run("escalate_main", {"tool_name": "Agent", "tool_response": "ran out of turns",
                           "tool_input": {"subagent_type": "card-worker",
                                          "description": "Kex card verdict", "prompt": "card h1"}},
         env=env)
    assert [i["desc"] for i in json.loads(pend.read_text())] == ["Kex card verdict"]
    r = dispatch("card-worker")
    assert denied(r) and "Kex card verdict" in r.stdout and 'subagent_type=\\"deep-worker\\"' in r.stdout
    assert not denied(dispatch("code-tracer"))               # only card-workers wait
    assert denied(dispatch("card-worker"))
    assert not denied(dispatch("card-worker"))               # twice per card, then it lets go
    # a second card waits; two deep-workers running: card-workers pass
    _run("escalate_main", {"tool_name": "Agent", "tool_response": "STATUS: UNSETTLED - x",
                           "tool_input": {"subagent_type": "card-worker", "description": "B"}},
         env=env)
    workers.write_text("".join(json.dumps({"event": "start", "agent_id": a,
                                           "agent_type": "deep-worker"}) + "\n" for a in "xy"))
    assert not denied(dispatch("card-worker"))
    workers.write_text(workers.read_text() + json.dumps({"event": "stop", "agent_id": "x"}) + "\n")
    assert denied(dispatch("card-worker"))                   # one running: B waits
    assert not denied(dispatch("deep-worker"))               # takes the oldest (the let-go one)
    assert [i["desc"] for i in json.loads(pend.read_text())] == ["B"]
    assert not denied(dispatch("deep-worker"))
    assert json.loads(pend.read_text()) == [] and not denied(dispatch("card-worker"))
    # no CRC_ESCALATIONS: no gate
    assert not denied(_run("orchestrate_gate_main", {"tool_name": "Agent", "tool_input": {
        "subagent_type": "card-worker"}}, env={}))


def test_a_deep_worker_that_stops_early_without_a_crash_is_sent_back(tmp_path):
    """A deep-worker on a hard card tends to stop itself early (~27 min) with
    a negative-leaning report. Before CRC_DEEP_MIN_S, a deep-worker stop
    without a crash is blocked with the reason (at most CRC_DEEP_HOLDS
    times) and not logged as a stop, so the round stays open for it. A crash,
    the time served, the holds used up, a card-worker, or no start on record:
    the stop goes through and is logged."""
    import time as _time
    log = tmp_path / "workers.jsonl"
    env = {"CRC_WORKERS_LOG": str(log), "CRC_DEEP_MIN_S": "2400", "CRC_DEEP_HOLDS": "2"}
    now = _time.time()

    def start(aid, kind="deep-worker", ago=60):
        with open(log, "a") as f:
            f.write(json.dumps({"ts": now - ago, "event": "start", "agent_id": aid,
                                "agent_type": kind}) + "\n")

    def stop(aid, msg="Verdict: unreachable\nSTATUS: SETTLED - unreachable", kind="deep-worker"):
        return _run("worker_stop_main", {"agent_id": aid, "agent_type": kind,
                                         "last_assistant_message": msg}, env=env)

    def stops():
        return [json.loads(l)["agent_id"] for l in log.read_text().splitlines()
                if json.loads(l)["event"] == "stop"]
    start("d1")
    for _ in range(2):
        out = json.loads(stop("d1").stdout)
        assert out["decision"] == "block" and "hypotheses with no input run yet" in out["reason"]
        assert "more minutes" in out["reason"] and "d1" not in stops()
    assert not stop("d1").stdout.strip() and stops() == ["d1"]          # holds used up
    start("d2")
    assert not stop("d2", "Found it.\nSTATUS: SETTLED - crash: promoted").stdout.strip()
    start("d3", ago=2500)
    assert not stop("d3").stdout.strip()                                # its time served
    start("c1", kind="card-worker")
    assert not stop("c1", kind="card-worker").stdout.strip()
    assert not stop("d9").stdout.strip()                                # no start on record
    assert stops() == ["d1", "d2", "d3", "c1", "d9"]


def test_dispatch_facts_are_pushed_into_worker_prompts(tmp_path):
    """A deep-worker may never run crs-frontier on its own, so the gate runs
    $CRC_FRONTIER_CMD on the file:line targets of a card-worker or
    deep-worker prompt (each once; the frontier for at most
    FACTS_MAX_TARGETS of them) and appends its output; other agents, no
    targets, the switch off, or a failing command leave the dispatch as it
    is; a pinned model is still stripped."""
    fake = tmp_path / "crs-frontier"
    fake.write_text("#!/bin/sh\necho \"FACTS for $*\"\n")
    fake.chmod(0o755)
    bad = tmp_path / "bad"
    bad.write_text("#!/bin/sh\nexit 1\n")
    bad.chmod(0o755)
    env = {"CRC_DISPATCH_FACTS": "1", "CRC_FRONTIER_CMD": str(fake)}
    prompt = ("Deep-dive the card at libssh2/src/kex.c:473 (see also src/kex.c:473, "
              "src/a.c:1 src/b.c:2 src/c.c:3 src/d.h:4).")

    def dispatch(kind, prompt=prompt, env=env, **extra):
        out = _run("orchestrate_gate_main", {"tool_name": "Agent", "tool_input": dict(
            {"subagent_type": kind, "description": "d", "prompt": prompt}, **extra)}, env=env)
        return json.loads(out.stdout)["hookSpecificOutput"] if out.stdout.strip() else None
    d = dispatch("deep-worker")
    p = d["updatedInput"]["prompt"]
    assert d["permissionDecision"] == "allow" and p.startswith(prompt)
    assert "Coverage frontier now (crs-frontier at dispatch" in p
    assert ("FACTS for libssh2/src/kex.c:473 src/kex.c:473 src/a.c:1 src/b.c:2 src/c.c:3 src/d.h:4 "
            "--reaching 3 --lifetime --max 2 --anchor" in p)
    card = dispatch("card-worker")["updatedInput"]["prompt"]
    assert "FACTS for" in card and "--anchor" not in card            # deep-workers only
    assert dispatch("code-tracer") is None
    assert dispatch("deep-worker", prompt="no targets here") is None
    assert dispatch("deep-worker", env={"CRC_FRONTIER_CMD": str(fake)}) is None
    assert dispatch("deep-worker", env=dict(env, CRC_FRONTIER_CMD=str(bad))) is None
    both = dispatch("deep-worker", env=dict(env, CRC_WORKER_MODEL_PINNED="1"), model="opus")
    assert "model" not in both["updatedInput"] and "FACTS for" in both["updatedInput"]["prompt"]
    assert gatehook.settings(orchestrate=True)["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] == 200


def test_dispatch_facts_keep_what_crs_frontier_printed_before_its_deadline(tmp_path):
    """The lifetime facts (static) are printed first and are ready before a
    slow frontier: on the deadline the gate keeps what was printed, so a
    dispatch whose facts time out still gets those."""
    slow = tmp_path / "slow"
    slow.write_text("#!/bin/sh\necho 'Lifetime (from the delta): early fact'\nsleep 30\necho late\n")
    slow.chmod(0o755)
    env = {"CRC_DISPATCH_FACTS": "1", "CRC_FRONTIER_CMD": str(slow),
           "CRC_DISPATCH_FACTS_TIMEOUT_S": "2"}
    out = _run("orchestrate_gate_main", {"tool_name": "Agent", "tool_input": {
        "subagent_type": "deep-worker", "description": "d", "prompt": "see src/k.c:11"}}, env=env)
    p = json.loads(out.stdout)["hookSpecificOutput"]["updatedInput"]["prompt"]
    assert "early fact" in p and "late" not in p


def test_background_mode_dispatches_in_the_background_and_caps_running_workers(tmp_path):
    """With CRC_WORKERS_BACKGROUND=1 every dispatch goes out with
    run_in_background; at most CRC_WORKERS_MAX card-workers and two
    deep-workers run (a dispatch the gate let through counts until its start
    is logged); past CRC_DISPATCH_UNTIL nothing is dispatched; a subagent's
    Bash loses run_in_background and the top level's Bash is still refused.
    Off (no CRC_WORKERS_BACKGROUND), dispatches pass unchanged."""
    import time as _time
    workers, olog = tmp_path / "workers.jsonl", tmp_path / "orchestrate.jsonl"
    env = {"CRC_WORKERS_BACKGROUND": "1", "CRC_WORKERS_MAX": "2", "CRC_WORKERS_LOG": str(workers),
           "CRC_ORCHESTRATE_LOG": str(olog), "CRC_DISPATCH_UNTIL": str(_time.time() + 600)}

    def dispatch(kind, e=env):
        out = _run("orchestrate_gate_main", {"session_id": "s", "tool_name": "Agent", "tool_input": {
            "subagent_type": kind, "description": "d", "prompt": "p"}}, env=e).stdout.strip()
        return json.loads(out)["hookSpecificOutput"] if out else {}
    first = dispatch("card-worker")
    assert first["permissionDecision"] == "allow" and first["updatedInput"]["run_in_background"] is True
    assert dispatch("card-worker")["permissionDecision"] == "allow"      # 2 sent, none started yet
    full = dispatch("card-worker")
    assert full["permissionDecision"] == "deny" and "2 card-workers are running" in \
        full["permissionDecisionReason"]
    now = _time.time()
    workers.write_text("".join(json.dumps({"ts": now, "event": "start", "agent_id": a,
                                           "agent_type": "card-worker"}) + "\n" for a in ("c1", "c2")))
    assert dispatch("card-worker")["permissionDecision"] == "deny"      # started: still 2
    with open(workers, "a") as f:
        f.write(json.dumps({"ts": now, "event": "stop", "agent_id": "c1", "source": "cli"}) + "\n")
    assert dispatch("card-worker")["permissionDecision"] == "allow"     # one ended
    assert dispatch("deep-worker")["permissionDecision"] == "allow"
    assert dispatch("deep-worker")["permissionDecision"] == "allow"
    assert dispatch("deep-worker")["permissionDecision"] == "deny"      # two at a time
    late = dispatch("code-tracer", {**env, "CRC_DISPATCH_UNTIL": str(now - 1)})
    assert late["permissionDecision"] == "deny" and "time is up" in late["permissionDecisionReason"]
    rows = [json.loads(l) for l in olog.read_text().splitlines()]
    assert [r["gated"] for r in rows] == [False, False, True, True, False, False, False, True, True]
    assert all(r["background"] for r in rows)
    # Bash inside a worker: foreground; at the top level: still refused
    bash = {"tool_name": "Bash", "tool_input": {"command": "make", "run_in_background": True}}
    out = json.loads(_run("orchestrate_gate_main", {**bash, "agent_id": "c2"}, env=env).stdout)
    assert out["hookSpecificOutput"]["updatedInput"] == {"command": "make"}
    out = json.loads(_run("orchestrate_gate_main", bash, env=env).stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert _run("orchestrate_gate_main", {**bash, "agent_id": "c2"}, env={}).stdout == ""
    off = {k: v for k, v in env.items() if k != "CRC_WORKERS_BACKGROUND"}
    assert dispatch("card-worker", off) == {}


def test_background_mode_takes_a_card_workers_report_at_its_stop(tmp_path):
    """A background dispatch's PostToolUse sees only "Async agent launched",
    so crc-escalate queues nothing then (otherwise every launch would count
    as a report with no STATUS line). The card-worker's report is its last
    message at SubagentStop: not SETTLED, its card (the first line of its
    dispatch prompt, from the transcript) waits for a deep-worker and the
    gate holds the next card-worker dispatch."""
    pend, workers, olog = tmp_path / "escalations.json", tmp_path / "workers.jsonl", \
        tmp_path / "orchestrate.jsonl"
    tr = tmp_path / "agent-c1.jsonl"
    tr.write_text(json.dumps({"type": "user", "message": {"role": "user",
                                                          "content": "Card 7: png.c:120 in f\nmore"}})
                  + "\n" + json.dumps({"type": "attachment"}) + "\n")
    env = {"CRC_WORKERS_BACKGROUND": "1", "CRC_ESCALATIONS": str(pend),
           "CRC_WORKERS_LOG": str(workers), "CRC_ORCHESTRATE_LOG": str(olog)}
    r = _run("escalate_main", {"tool_name": "Agent", "tool_response": "Async agent launched successfully.",
                               "tool_input": {"subagent_type": "card-worker", "prompt": "Card 7"}},
             env=env)
    assert r.stdout.strip() == "" and not pend.exists()
    _run("worker_stop_main", {"agent_id": "c0", "agent_type": "card-worker",
                              "agent_transcript_path": str(tr),
                              "last_assistant_message": "STATUS: SETTLED - safe"}, env=env)
    assert not pend.exists()
    _run("worker_stop_main", {"agent_id": "c1", "agent_type": "card-worker",
                              "agent_transcript_path": str(tr),
                              "last_assistant_message": "Verdict: open\nSTATUS: UNSETTLED - furthest: x"},
         env=env)
    assert [i["desc"] for i in json.loads(pend.read_text())] == ["Card 7: png.c:120 in f"]
    assert [json.loads(l)["agent_id"] for l in workers.read_text().splitlines()] == ["c0", "c1"]
    r = _run("orchestrate_gate_main", {"tool_name": "Agent", "tool_input": {
        "subagent_type": "card-worker", "prompt": "next"}}, env=env)
    assert "Card 7: png.c:120 in f" in r.stdout and "deny" in r.stdout
    # foreground mode: the stop queues nothing (crc-escalate did it from the result)
    pend.unlink()
    _run("worker_stop_main", {"agent_id": "c2", "agent_type": "card-worker",
                              "agent_transcript_path": str(tr), "last_assistant_message": "no status"},
         env={k: v for k, v in env.items() if k != "CRC_WORKERS_BACKGROUND"})
    assert not pend.exists()


def test_the_sweep_gate_lets_the_thread_stop_while_background_workers_run(tmp_path):
    """In background mode the orchestrator ends its turn right after
    dispatching; the CLI waits for the workers and wakes it with each report.
    That stop is not the round's end, so the sweep gate neither blocks it nor
    spends one of its blocks on it."""
    from cc_fuzzer_core import sweep
    path = tmp_path / "sweep.json"
    sweep.save(sweep.build("--- a/x.c\n+++ b/x.c\n@@ -1,1 +1,2 @@\n x\n+  memcpy(a, b, n);\n"), path)
    running = {"stop_hook_active": False, "session_id": "s",
               "background_tasks": [{"id": "a1", "type": "subagent", "status": "running"}]}
    assert _run("sweep_gate_main", running, "--file", str(path)).stdout == ""
    done = {**running, "background_tasks": [{"id": "a1", "type": "subagent", "status": "completed"}]}
    assert json.loads(_run("sweep_gate_main", done, "--file", str(path)).stdout)["decision"] == "block"


def test_a_card_worker_that_ended_with_no_subagent_stop_waits_for_a_deep_worker(tmp_path, monkeypatch):
    """A subagent that ends at its turn limit fires no SubagentStop, so the
    hook never sees its report. The finder calls worker_ended on the CLI's
    end event: a card-worker with no hook stop on record waits for a
    deep-worker (no report, so no STATUS line); one the hook saw stop,
    another kind, or a card already queued for the same worker queues
    nothing."""
    from cc_fuzzer_crc import hosthooks
    pend, workers, olog = tmp_path / "escalations.json", tmp_path / "workers.jsonl", \
        tmp_path / "orchestrate.jsonl"
    tr = tmp_path / "agent-c1.jsonl"
    tr.write_text(json.dumps({"type": "user", "message": {"content": "Card 9: a.c:5\nrest"}}) + "\n")
    for k, v in {"CRC_ESCALATIONS": pend, "CRC_WORKERS_LOG": workers, "CRC_ORCHESTRATE_LOG": olog}.items():
        monkeypatch.setenv(k, str(v))
    rows = [{"event": "start", "agent_id": "c1", "agent_type": "card-worker"},
            {"event": "start", "agent_id": "c2", "agent_type": "card-worker"},
            {"event": "start", "agent_id": "d1", "agent_type": "deep-worker"},
            {"event": "stop", "agent_id": "c2", "agent_type": "card-worker"},
            {"event": "stop", "agent_id": "c1", "source": "cli"},
            {"event": "stop", "agent_id": "c2", "source": "cli"}]
    workers.write_text("".join(json.dumps(r) + "\n" for r in rows))
    assert hosthooks.worker_ended("c1", str(tr)) is True
    assert [(i["desc"], i["agent_id"]) for i in json.loads(pend.read_text())] == [("Card 9: a.c:5", "c1")]
    assert hosthooks.worker_ended("c1", str(tr)) is False          # once per worker
    assert hosthooks.worker_ended("c2", str(tr)) is False          # the hook saw it stop
    assert hosthooks.worker_ended("d1", str(tr)) is False          # not a card-worker
    assert hosthooks.worker_ended("zz", str(tr)) is False          # no start on record
    assert [json.loads(l)["via"] for l in olog.read_text().splitlines()] == ["cli-end"]
    # no output_file (a turn-limit end's task_updated): the transcript is found
    # beside the session's, from the start hook's transcript_path
    sess = tmp_path / "proj" / "s1.jsonl"
    (tmp_path / "proj" / "s1" / "subagents").mkdir(parents=True)
    (tmp_path / "proj" / "s1" / "subagents" / "agent-c3.jsonl").write_text(
        json.dumps({"type": "user", "message": {"content": "Card 3: b.c:7"}}) + "\n")
    _run("worker_brief_main", {"agent_id": "c3", "agent_type": "card-worker",
                               "transcript_path": str(sess)}, env={"CRC_WORKERS_LOG": str(workers)})
    assert hosthooks.worker_ended("c3", "") is True
    assert json.loads(pend.read_text())[-1]["desc"] == "Card 3: b.c:7"


def test_the_orchestrator_may_not_end_its_round_while_work_waits_and_no_worker_runs(tmp_path):
    """Once every worker has ended, the thread tends to end its round even
    with escalations due, leaving the workers idle while the next round
    starts. crc-orchestrate-stop blocks that Stop while time is left, and
    again only after a dispatch; it passes when workers run, nothing waits,
    time is up, for a subagent and outside background mode."""
    import time
    log, esc, feed = tmp_path / "orchestrate.jsonl", tmp_path / "esc.json", tmp_path / "next.md"
    esc.write_text(json.dumps([{"desc": "card c1"}]))
    feed.write_text("# The next cards\n\nNo further cards now.\n")
    env = {"CRC_ORCHESTRATE_LOG": str(log), "CRC_ESCALATIONS": str(esc), "CRC_CARDS_NEXT": str(feed),
           "CRC_WORKERS_BACKGROUND": "1", "CRC_DISPATCH_UNTIL": str(int(time.time() + 3600))}
    stop = {"session_id": "s1", "hook_event_name": "Stop", "background_tasks": []}

    def blocked(ev=stop, **over):
        out = _run("orchestrate_stop_main", ev, env={**env, **over}).stdout.strip()
        return json.loads(out)["reason"] if out else None
    why = blocked()
    assert why and "1 card(s) wait for a deep-worker" in why
    assert blocked() is None                                  # no dispatch since: it may end
    log.write_text(json.dumps({"subagent_type": "deep-worker", "ts": 1}) + "\n")
    assert blocked()                                          # progress: block again
    (tmp_path / "orchestrate.jsonl.stopgate").unlink()
    esc.write_text("[]")
    assert blocked() is None                                  # nothing waits
    feed.write_text("# The next cards\n\n## Card 1 ...\n")
    assert "the next cards are in" in blocked()
    (tmp_path / "orchestrate.jsonl.stopgate").unlink()
    assert blocked(dict(stop, background_tasks=[{"status": "running"}])) is None
    assert blocked(dict(stop, agent_id="w1")) is None
    assert blocked(CRC_DISPATCH_UNTIL=str(int(time.time() + 100))) is None
    assert blocked(CRC_WORKERS_BACKGROUND="0") is None
    assert blocked() is not None
    hooks = gatehook.settings(orchestrate=True)["hooks"]["Stop"][0]["hooks"]
    assert [h["command"] for h in hooks] == ["crc-orchestrate-stop"]
    assert "Stop" not in gatehook.settings()["hooks"]

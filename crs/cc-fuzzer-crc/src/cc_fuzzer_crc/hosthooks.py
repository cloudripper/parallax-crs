"""Claude Code hook adapters for cc-fuzzer's host-neutral checks.

cc-fuzzer's core answers with decisions, never hook JSON (the plugin's own
hook scripts translate for interactive use). These are the CRS's
translators, installed through `claude --settings` by gatehook.settings():

    crc-dedup-hook   PreToolUse + PostToolBatch: a tool call repeated within
                     one response runs once (cc_fuzzer_core.hygiene). Left
                     alone, the model puts about 32% of its Reads and 28% of
                     its Bash calls into a response twice.
    crc-sweep-gate   Stop: a delta round may not end while the sweep has open
                     items (cc_fuzzer_core.sweep), at most 3 times, and again
                     only after progress. `--file <sweep.json>`.
    crc-governor-hook  PostToolBatch (finder only): after CRC_GOVERNOR_READS
                     (default 30) reading calls with no input run, a nudge to
                     run one, as additionalContext before the next request
                     (cc_fuzzer_core.governor). Without it, about 88.6% of
                     calls read and 2.6% run an input. 0 switches it off.
    crc-orchestrate-gate  PreToolUse (finder, CRC_ORCHESTRATE=1): the round's
                     top-level thread plans, dispatches and reviews; its work
                     tools (Bash, Write, Edit, ...) are refused and run in a
                     `card-worker` subagent instead. A call inside a subagent
                     carries `agent_id` and always passes. After ctxctl's gate.
    crc-orchestrate-stop  Stop (with the gate, background workers): the round's
                     top-level thread may not end the round while no worker
                     runs, time is left and work waits (escalations due, or
                     cards in the feed); again only after a dispatch.
    crc-worker-brief SubagentStart (with the gate): the report every subagent
                     returns, as additionalContext. The orchestrator sees only
                     a subagent's final message. It and crc-worker-stop
                     (SubagentStop) log each worker's start and end to
                     $CRC_WORKERS_LOG.

All read the hook input on stdin, and never block on their own error.
"""
from __future__ import annotations

import json
import subprocess
import sys


def dedup_main(argv=None) -> int:
    from cc_fuzzer_core import hygiene
    try:
        ev = json.loads(sys.stdin.read() or "{}")
        name, session = ev.get("hook_event_name"), str(ev.get("session_id") or "")
        if name == "PostToolBatch":
            hygiene.batch_end(session)
        elif name == "PreToolUse":
            reason = hygiene.call(session, str(ev.get("prompt_id") or ""),
                                  str(ev.get("tool_use_id") or ""), str(ev.get("tool_name") or ""),
                                  ev.get("tool_input"))
            if reason:
                print(json.dumps({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse", "permissionDecision": "deny",
                    "permissionDecisionReason": reason}}))
    except Exception:  # noqa: BLE001 - a broken hook must not block work
        pass
    return 0


GOVERNOR_HOW = "`crc-promote-pov <file>` gives the verdict, or run the harness binary on it"


GOVERNOR_LOG_ENV = "CRC_GOVERNOR_LOG"


def _log_nudge(session: str, text: str) -> None:
    """One JSON line per nudge in $CRC_GOVERNOR_LOG. Claude Code does not put
    a PostToolBatch hook's additionalContext in the stream log, so without
    this no run shows whether the governor fired."""
    import os
    import re
    import time
    path = os.environ.get(GOVERNOR_LOG_ENV)
    if not path:
        return
    m = re.match(r"(\d+) reading", text)
    with open(path, "a") as f:
        f.write(json.dumps({"ts": round(time.time(), 1), "session": session,
                            "reads": int(m.group(1)) if m else None}) + "\n")


def governor_main(argv=None) -> int:
    import os
    import re
    from cc_fuzzer_core import governor
    try:
        ev = json.loads(sys.stdin.read() or "{}")
        if os.environ.get("CRC_ORCHESTRATE") == "1" and not ev.get("agent_id"):
            return 0                  # the orchestrator reads and dispatches; workers run inputs
        threshold = int(os.environ.get("CRC_GOVERNOR_READS") or governor.THRESHOLD)
        harness = os.environ.get("CRC_HARNESS") or os.environ.get("OSS_CRS_TARGET_HARNESS") or ""
        patterns = tuple(governor.DEFAULT_RUN_PATTERNS)
        if harness and re.fullmatch(r"[\w.+-]+", harness):
            patterns += (rf"(^|[\s/;&|(]){re.escape(harness)}(\s|$)",)
        text = governor.observe(str(ev.get("session_id") or ""), ev.get("tool_calls") or [],
                                threshold=threshold, run_patterns=patterns, how=GOVERNOR_HOW)
        if text:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolBatch",
                                                     "additionalContext": text}}))
            _log_nudge(str(ev.get("session_id") or ""), text)
    except Exception:  # noqa: BLE001 - a broken governor must not disturb work
        pass
    return 0


def sweep_gate_main(argv=None) -> int:
    import argparse
    from cc_fuzzer_core import sweep
    ap = argparse.ArgumentParser(prog="crc-sweep-gate")
    ap.add_argument("--file", required=True)
    a = ap.parse_args(sys.argv[1:] if argv is None else argv)
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        ev = {}
    if _background_running(ev):
        return 0                      # the CLI waits for them and wakes this thread
    try:
        doc = sweep.load(a.file)
        block, msg = sweep.gate(doc, stop_hook_active=bool(ev.get("stop_hook_active")),
                                session=str(ev.get("session_id") or ""))
        sweep.save(doc, a.file)
    except Exception:  # noqa: BLE001 - no sweep, nothing to enforce
        return 0
    if block:
        print(json.dumps({"decision": "block", "reason": msg}))
    return 0


#: What the orchestrating thread may call itself: read, plan, dispatch.
ORCHESTRATOR_TOOLS = ("Read", "Grep", "Glob", "Agent", "Task", "TodoWrite")
ORCHESTRATE_DENY = ("This thread plans, dispatches and reviews; it does not run commands or "
                    "write files. Give the work to a card-worker: Agent(subagent_type="
                    "\"card-worker\", prompt=\"<one card or hypothesis, what to establish, "
                    "what to return>\"). Independent cards can go to several workers in one "
                    "response. Read stays available here for code, crash reports and the files "
                    "workers name.")
WORKER_BRIEF = (
    "The orchestrator sees only your final message, so end with this report:\n"
    "- Task: the card or question you were given.\n"
    "- Verdict: one of crash, reached, unreachable, safe, open.\n"
    "- Evidence: file:line references, each command you ran and the output lines that decide "
    "the verdict. For unreachable or safe, the condition that blocks it and where that "
    "condition is set.\n"
    "- Inputs: each input you built (its path) and what running it showed.\n"
    "- Crashes: paths of crashing inputs you wrote to the candidates dir and their "
    "crc-promote-pov result.\n"
    "- Open: what you could not check, and the next step you would take.\n"
    "Its last line is the status: `STATUS: SETTLED - <verdict>` when the evidence decides "
    "it, else `STATUS: UNSETTLED - furthest: <file:line of the check the furthest input "
    "stopped at>; next: <the change you would try next>`.")
ESCALATE = ("This {kind} report is not SETTLED ({why}). The round's rule: send this card to a "
            "deep-worker in your next response, Agent(subagent_type=\"deep-worker\"), with "
            "the card, this report and the worker's notes file, together with the next "
            "card-workers; skip it only if another report has since settled this card.")


def orchestrate_gate_main(argv=None) -> int:
    import os
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    tool = str(ev.get("tool_name") or "")
    if ev.get("agent_id"):
        ti = ev.get("tool_input") or {}
        if tool == "Bash" and _background() and ti.get("run_in_background"):
            ti = {k: v for k, v in ti.items() if k != "run_in_background"}
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                     "permissionDecision": "allow",
                                                     "updatedInput": ti}}))
        return 0                      # a subagent: never restricted
    if tool in ("Agent", "Task"):
        return _dispatch(ev)
    writable = os.environ.get("CRC_ORCHESTRATOR_WRITABLE")
    if writable and tool in ("Write", "Edit") and \
            str((ev.get("tool_input") or {}).get("file_path") or "") == writable:
        return 0                      # its notes file
    allowed = os.environ.get("CRC_ORCHESTRATOR_TOOLS")
    allowed = tuple(t.strip() for t in allowed.split(",")) if allowed else ORCHESTRATOR_TOOLS
    if not tool or tool in allowed:
        return 0
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": "deny",
                                             "permissionDecisionReason": ORCHESTRATE_DENY}}))
    return 0


#: crc-escalate's context alone is not enough: given only that, the
#: orchestrator tends to re-send an unsettled card to card-workers and accept a
#: later "unreachable" instead of escalating. So a card whose report was not
#: SETTLED waits in $CRC_ESCALATIONS; while one waits and fewer than
#: DEEP_PARALLEL deep-workers run, a card-worker dispatch is refused (at most
#: GATE_REFUSALS times per card), and a deep-worker dispatch takes the oldest
#: waiting card.
DEEP_PARALLEL = 2
GATE_REFUSALS = 2
GATE_DENY = ("A card-worker report came back not SETTLED and waits for a deep-worker: "
             "\"{desc}\". Send it first: Agent(subagent_type=\"deep-worker\", prompt=...) "
             "with that card, the report and the worker's notes file. Put the deep-worker "
             "before any card-workers in the same response; they run in parallel.")


#: With CRC_WORKERS_BACKGROUND=1 the orchestrator's workers run
#: in the background (the finder unsets CLAUDE_CODE_DISABLE_BACKGROUND_TASKS
#: for the round). Every dispatch is sent with run_in_background; a subagent's
#: Bash is not (the gate strips it: a backgrounded build or harness run gets
#: polled with sleeps). At most CRC_WORKERS_MAX card-workers and DEEP_PARALLEL
#: deep-workers run at once, and past CRC_DISPATCH_UNTIL (the round's time
#: limit, epoch s) nothing more is dispatched. A background dispatch's
#: PostToolUse sees no report, so a card-worker's report is checked at its
#: SubagentStop instead (_escalate_from_stop).
BACKGROUND_ENV = "CRC_WORKERS_BACKGROUND"
DISPATCH_UNTIL_ENV = "CRC_DISPATCH_UNTIL"
#: a dispatch the gate let through counts as running for this long before its
#: SubagentStart is logged (several dispatches in one response pass the gate
#: before any of them starts)
DISPATCH_PENDING_S = 120
DISPATCH_LATE = ("The round's time is up: dispatch nothing more. Record the cards still open "
                 "in your notes file and end your turn; running workers finish on their own "
                 "and their reports still reach you.")
WORKERS_FULL = ("{n} {kind}s are running, the most at a time. Dispatch this one when a running "
                "worker's report arrives; until then end your turn (each report wakes you).")


def _background() -> bool:
    import os
    return os.environ.get(BACKGROUND_ENV) == "1"


def _background_running(ev: dict) -> bool:
    """A Stop hook's input lists the session's background tasks: any still running?"""
    return any(isinstance(t, dict) and t.get("status") == "running"
               for t in ev.get("background_tasks") or [])


def _running(kind: str, now: float | None = None) -> int:
    """Workers of `kind` running now: started and not stopped ($CRC_WORKERS_LOG),
    plus dispatches the gate let through in the last DISPATCH_PENDING_S
    ($CRC_ORCHESTRATE_LOG) beyond the starts logged in that time."""
    import os
    import time
    now = time.time() if now is None else now
    open_, recent_starts = {}, 0
    try:
        log = os.environ.get("CRC_WORKERS_LOG")
        for ln in open(log).read().splitlines() if log else []:
            e = json.loads(ln)
            if e.get("event") == "start" and e.get("agent_type") == kind:
                open_[e.get("agent_id")] = 1
                recent_starts += now - float(e.get("ts") or 0) < DISPATCH_PENDING_S
            elif e.get("event") == "stop":
                open_.pop(e.get("agent_id"), None)
    except (OSError, ValueError):
        pass
    recent_sent = 0
    try:
        log = os.environ.get("CRC_ORCHESTRATE_LOG")
        for ln in open(log).read().splitlines() if log else []:
            e = json.loads(ln)
            recent_sent += (e.get("subagent_type") == kind and "event" not in e
                            and not e.get("gated")
                            and now - float(e.get("ts") or 0) < DISPATCH_PENDING_S)
    except (OSError, ValueError):
        pass
    return len(open_) + max(0, recent_sent - recent_starts)


def _gate_background(kind: str) -> str | None:
    """The refusal reason for a background dispatch, or None."""
    import os
    import time
    if not _background():
        return None
    try:
        until = float(os.environ.get(DISPATCH_UNTIL_ENV) or 0)
    except ValueError:
        until = 0
    if until and time.time() >= until:
        return DISPATCH_LATE
    cap = {"card-worker": int(os.environ.get("CRC_WORKERS_MAX", "3") or 3),
           "deep-worker": DEEP_PARALLEL}.get(kind)
    if cap and (n := _running(kind)) >= cap:
        return WORKERS_FULL.format(n=n, kind=kind)
    return None


#: Once every worker has ended, the thread tends to end its round even with
#: escalations due. A new round takes ~7 min to prepare and its thread ~4 min
#: to read before dispatching, so each such early end leaves the workers idle
#: for over 10 minutes; crc-orchestrate-stop blocks it while work waits.
ORCH_STOP = ("No worker is running and the round has time left, but work waits: {what}. "
             "Dispatch it now, up to the caps (deep-workers first for the escalations), "
             "instead of ending the round. End the round only when nothing is left to "
             "dispatch.")
ORCH_STOP_MARGIN_S = 300
ORCH_STOP_MAX = 30


def _dispatches() -> int:
    """Dispatches the gate let through so far ($CRC_ORCHESTRATE_LOG)."""
    import os
    log = os.environ.get("CRC_ORCHESTRATE_LOG")
    try:
        rows = [json.loads(ln) for ln in open(log).read().splitlines()] if log else []
    except (OSError, ValueError):
        return 0
    return sum(1 for e in rows if "event" not in e and not e.get("gated"))


def _waiting_work() -> str | None:
    """What waits for a worker: escalations due, cards in the feed, or None."""
    import os
    what = []
    n = len(_pending_load())
    if n:
        what.append(f"{n} card(s) wait for a deep-worker")
    feed = os.environ.get("CRC_CARDS_NEXT")
    try:
        text = open(feed).read() if feed else ""
    except OSError:
        text = ""
    if text.strip() and "No further cards now." not in text:
        what.append(f"the next cards are in {feed}")
    return "; ".join(what) or None


def orchestrate_stop_main(argv=None) -> int:
    import os
    import time
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    try:
        if ev.get("agent_id") or not _background() or _background_running(ev):
            return 0                  # a subagent, or the CLI waits for running workers
        until = float(os.environ.get(DISPATCH_UNTIL_ENV) or 0)
        if not until or time.time() >= until - ORCH_STOP_MARGIN_S:
            return 0
        what = _waiting_work()
        if not what:
            return 0
        state_path = (os.environ.get("CRC_ORCHESTRATE_LOG") or "") + ".stopgate"
        try:
            state = json.loads(open(state_path).read())
        except (OSError, ValueError):
            state = {}
        n = _dispatches()
        if state.get("blocks", 0) >= ORCH_STOP_MAX or \
                (state.get("blocks") and n <= state.get("dispatches", -1)):
            return 0                  # no dispatch since the last block: let it end
        with open(state_path, "w") as f:
            json.dump({"blocks": state.get("blocks", 0) + 1, "dispatches": n}, f)
    except Exception:  # noqa: BLE001 - never block on our own error
        return 0
    print(json.dumps({"decision": "block", "reason": ORCH_STOP.format(what=what)}))
    return 0


def _pending_path():
    import os
    return os.environ.get("CRC_ESCALATIONS")


def _pending_load() -> list:
    p = _pending_path()
    try:
        return json.loads(open(p).read()) if p else []
    except (OSError, ValueError):
        return []


def _pending_save(items: list) -> None:
    p = _pending_path()
    if not p:
        return
    try:
        with open(p + ".tmp", "w") as f:
            json.dump(items, f)
        import os
        os.replace(p + ".tmp", p)
    except OSError:
        pass


def _deep_running() -> int:
    """deep-workers started and not stopped, from $CRC_WORKERS_LOG."""
    import os
    log = os.environ.get("CRC_WORKERS_LOG")
    open_ = {}
    try:
        for ln in open(log).read().splitlines() if log else []:
            e = json.loads(ln)
            if e.get("event") == "start" and e.get("agent_type") == "deep-worker":
                open_[e.get("agent_id")] = 1
            elif e.get("event") == "stop":
                open_.pop(e.get("agent_id"), None)
    except (OSError, ValueError):
        return 0
    return len(open_)


def _gate_dispatch(kind: str) -> str | None:
    """The refusal reason for this dispatch, or None (see GATE_DENY)."""
    if not _pending_path():
        return None
    items = _pending_load()
    if kind == "deep-worker":
        if items:
            _pending_save(items[1:])
        return None
    if kind != "card-worker" or _deep_running() >= DEEP_PARALLEL:
        return None
    for it in items:
        if it.get("refusals", 0) < GATE_REFUSALS:
            it["refusals"] = it.get("refusals", 0) + 1
            _pending_save(items)
            return GATE_DENY.format(desc=it.get("desc") or "an earlier card")
    return None


#: A deep-worker may never call crs-frontier, though its definition says to,
#: and facts pushed into the prompt reach the model far more reliably than a
#: pointer to a file. So at dispatch the gate runs $CRC_FRONTIER_CMD on the
#: file:line targets in a card-worker or deep-worker prompt and appends what
#: it prints.
FACTS_KINDS = ("card-worker", "deep-worker")
FACTS_MAX_TARGETS = 2
FACTS_HEADER = ("\n\nCoverage frontier now (crs-frontier at dispatch, from the current "
                "corpus): where inputs stop on the way to these lines (for a function that "
                "never runs, at its callers), corpus inputs that already get that far, and, "
                "for a pointer the delta leaves dangling, the stages a crash needs. Start from "
                "those inputs; run crs-frontier again after each new input to see whether the "
                "frontier moved.\n")


def _dispatch_facts(prompt: str, kind: str = "") -> str | None:
    """crs-frontier's output for the file:line targets in `prompt`, or None."""
    import os
    import re
    if os.environ.get("CRC_DISPATCH_FACTS") != "1":
        return None
    targets = []
    for m in re.finditer(r"([\w./+-]+\.(?:c|cc|cpp|cxx|h|hpp)):(\d+)", prompt):
        t = f"{m.group(1)}:{m.group(2)}"
        if t not in targets:
            targets.append(t)
    if not targets:
        return None
    # every target goes in (the lifetime facts look at all of them); the
    # coverage frontier is computed for FACTS_MAX_TARGETS, nearest the delta
    cmd = [os.environ.get("CRC_FRONTIER_CMD", "crs-frontier"), *targets[:40],
           "--reaching", "3", "--lifetime", "--max", str(FACTS_MAX_TARGETS),
           *(["--anchor"] if kind == "deep-worker" else [])]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=float(os.environ.get("CRC_DISPATCH_FACTS_TIMEOUT_S", "150")))
        out, ok = (r.stdout or "").strip(), r.returncode == 0
    except subprocess.TimeoutExpired as e:
        # what it printed before the deadline (the lifetime facts come first)
        raw = e.stdout or ""
        out, ok = (raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw).strip(), True
    except OSError:
        return None
    return out if ok and out else None


def _dispatch(ev: dict) -> int:
    """A dispatch from the orchestrator: logged ($CRC_ORCHESTRATE_LOG, one JSON
    line each). The Agent tool takes a per-call `model` that beats the
    definition's; unless CRC_WORKER_MODEL_PINNED=0 it is dropped, so every
    worker runs on CRC_WORKER_MODEL (a run stays on one worker model)."""
    import os
    import time
    ti = dict(ev.get("tool_input") or {})
    kind = str(ti.get("subagent_type") or "")
    deny = _gate_background(kind) or _gate_dispatch(kind)
    bg = _background() and not ti.get("run_in_background")
    asked = ti.get("model")
    pinned = os.environ.get("CRC_WORKER_MODEL_PINNED", "1") != "0"
    strip = bool(asked) and pinned
    log = os.environ.get("CRC_ORCHESTRATE_LOG")
    if log:
        try:
            with open(log, "a") as f:
                f.write(json.dumps({"ts": round(time.time(), 1), "session": ev.get("session_id"),
                                    "subagent_type": ti.get("subagent_type"), "model_asked": asked,
                                    "model_stripped": strip,
                                    "prompt_chars": len(str(ti.get("prompt") or "")),
                                    "gated": bool(deny), "background": _background() or None}) + "\n")
        except OSError:
            pass
    if deny:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "permissionDecision": "deny",
                                                 "permissionDecisionReason": deny}}))
        return 0
    facts = None
    if str(ti.get("subagent_type") or "") in FACTS_KINDS:
        try:
            facts = _dispatch_facts(str(ti.get("prompt") or ""), str(ti.get("subagent_type") or ""))
        except Exception:  # noqa: BLE001 - facts never block a dispatch
            facts = None
    if facts:
        ti["prompt"] = str(ti.get("prompt") or "") + FACTS_HEADER + facts
    if strip:
        ti.pop("model", None)
    if bg:
        ti["run_in_background"] = True
    if strip or facts or bg:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "permissionDecision": "allow",
                                                 "updatedInput": ti}}))
    return 0


def _worker_event(ev: dict, event: str) -> None:
    """One JSON line per subagent start or stop in $CRC_WORKERS_LOG: the finder
    reads it to keep a round open while a deep-worker is still working."""
    import os
    import time
    log = os.environ.get("CRC_WORKERS_LOG")
    if not log:
        return
    try:
        with open(log, "a") as f:
            row = {"ts": round(time.time(), 1), "event": event,
                   "agent_id": ev.get("agent_id"), "agent_type": ev.get("agent_type")}
            if event == "start" and ev.get("transcript_path"):
                row["transcript"] = ev["transcript_path"]   # the parent session's
            f.write(json.dumps(row) + "\n")
    except OSError:
        pass


def worker_brief_main(argv=None) -> int:
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001 - the brief never blocks a spawn
        ev = {}
    _worker_event(ev, "start")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "SubagentStart",
                                             "additionalContext": WORKER_BRIEF}}))
    return 0


#: A deep-worker tends to stop early (after ~27 min, ~155 of 400 turns, on a
#: hard libssh2 card) with a negative-leaning report and no input that reached
#: a crash. So a deep-worker that tries to stop before CRC_DEEP_MIN_S without
#: a crash is sent back, at most CRC_DEEP_HOLDS times, to run inputs for the
#: hypotheses it has not yet tested.
DEEP_HOLD = ("Not yet: this candidate has about {left} more minutes. An unreachable, safe "
             "or open answer needs every hypothesis tested with a real input through the "
             "harness, and every place that sets the blocking condition checked. In your "
             "notes file, list the hypotheses with no input run yet and the check where "
             "your furthest input stopped; then build and run inputs for them, varying one "
             "thing at a time. Report again (with its STATUS line) when each one has an "
             "input and a result, or when an input crashes.")


def _deep_hold(ev: dict) -> str | None:
    """The reason to keep a stopping deep-worker working, or None."""
    import os
    import re
    import time
    if ev.get("agent_type") != "deep-worker":
        return None
    min_s = float(os.environ.get("CRC_DEEP_MIN_S", "2400") or 0)
    max_holds = int(os.environ.get("CRC_DEEP_HOLDS", "2") or 0)
    log = os.environ.get("CRC_WORKERS_LOG")
    if min_s <= 0 or max_holds <= 0 or not log:
        return None
    report = str(ev.get("last_assistant_message") or "")
    if re.search(r"STATUS:\s*SETTLED\s*[-\u2014:]\s*\**\s*crash", report, re.I):
        return None                      # it found what it was looking for
    aid = ev.get("agent_id")
    started = None
    try:
        for ln in open(log).read().splitlines():
            e = json.loads(ln)
            if e.get("event") == "start" and e.get("agent_id") == aid:
                started = float(e.get("ts") or 0)
    except (OSError, ValueError):
        return None
    if started is None or time.time() - started >= min_s:
        return None
    holds_path = log + ".holds"
    try:
        holds = json.loads(open(holds_path).read())
    except (OSError, ValueError):
        holds = {}
    if holds.get(aid, 0) >= max_holds:
        return None
    holds[aid] = holds.get(aid, 0) + 1
    try:
        with open(holds_path, "w") as f:
            json.dump(holds, f)
    except OSError:
        return None
    left = max(1, int((min_s - (time.time() - started)) / 60))
    return DEEP_HOLD.format(left=left)


def worker_stop_main(argv=None) -> int:
    """SubagentStop (orchestrate mode): record the worker's end, unless a
    deep-worker is held to keep working (_deep_hold); then it is not logged
    as stopped, so the round stays open for it."""
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001
        ev = {}
    reason = None
    try:
        reason = _deep_hold(ev)
    except Exception:  # noqa: BLE001 - the hold never breaks a stop
        reason = None
    if reason:
        print(json.dumps({"decision": "block", "reason": reason}))
        return 0
    _worker_event(ev, "stop")
    if _background() and ev.get("agent_type") == "card-worker":
        try:
            _escalate_from_stop(ev)
        except Exception:  # noqa: BLE001 - never breaks a stop
            pass
    return 0


def _dispatch_prompt(ev: dict) -> str:
    """The prompt a subagent was dispatched with: the first line of its
    transcript (agent_transcript_path) is that user message."""
    try:
        with open(str(ev.get("agent_transcript_path") or "")) as f:
            m = json.loads(f.readline()).get("message") or {}
        c = m.get("content")
        return c if isinstance(c, str) else _report_text(c)
    except (OSError, ValueError, AttributeError):
        return ""


def _escalate_from_stop(ev: dict) -> None:
    """Background mode: a card-worker's report (its last message) that is not
    `STATUS: SETTLED` waits in $CRC_ESCALATIONS for a deep-worker, as
    escalate_main does for a foreground report; the gate then sends the
    orchestrator's next card-worker dispatch back with GATE_DENY."""
    import os
    import re
    import time
    found = re.findall(r"STATUS:\s*(SETTLED|UNSETTLED)", str(ev.get("last_assistant_message") or ""))
    if found and found[-1] == "SETTLED":
        return
    aid = ev.get("agent_id")
    pending = _pending_load()
    if aid and any(it.get("agent_id") == aid for it in pending):
        return                        # queued already (its stop and its CLI end)
    prompt = _dispatch_prompt(ev)
    if _pending_path():
        _pending_save(pending + [{"desc": prompt.strip().split("\n")[0][:120],
                                  "card": prompt[:300], "refusals": 0, "agent_id": aid}])
    log = os.environ.get("CRC_ORCHESTRATE_LOG")
    if log:
        with open(log, "a") as f:
            f.write(json.dumps({"ts": round(time.time(), 1), "session": ev.get("session_id"),
                                "event": "escalation_due", "subagent_type": "card-worker",
                                "status": found[-1] if found else None,
                                "via": ev.get("via") or "stop"}) + "\n")


def worker_ended(agent_id: str, transcript: str = "") -> bool:
    """The finder's call for a subagent end the CLI reported (background
    mode, a few seconds after it): a card-worker with no SubagentStop on
    record ended at its turn limit, which fires no SubagentStop (Claude Code
    2.1.285). With no report, no STATUS line:
    it waits for a deep-worker like an UNSETTLED one. True when queued."""
    import os
    log = os.environ.get("CRC_WORKERS_LOG")
    kind, hook_stop, parent = None, False, ""
    try:
        for ln in open(log).read().splitlines() if log else []:
            e = json.loads(ln)
            if e.get("agent_id") != agent_id:
                continue
            if e.get("event") == "start":
                kind, parent = e.get("agent_type"), str(e.get("transcript") or "")
            elif e.get("event") == "stop" and e.get("source") != "cli":
                hook_stop = True
    except (OSError, ValueError):
        return False
    if kind != "card-worker" or hook_stop:
        return False
    if not (transcript and os.path.exists(transcript)) and parent.endswith(".jsonl"):
        # the CLI keeps a subagent's transcript beside its session's (Claude Code 2.1.285);
        # a turn-limit end's first event (task_updated) names no output_file
        transcript = f"{parent[:-6]}/subagents/agent-{agent_id}.jsonl"
    before = len(_pending_load())
    _escalate_from_stop({"agent_id": agent_id, "agent_transcript_path": transcript,
                         "last_assistant_message": "", "via": "cli-end"})
    return len(_pending_load()) > before


def _report_text(resp) -> str:
    """The text of an Agent tool's result, whatever shape the CLI gives it."""
    if isinstance(resp, str):
        return resp
    if isinstance(resp, dict):
        return _report_text(resp.get("content") if "content" in resp else
                            resp.get("result", json.dumps(resp)))
    if isinstance(resp, list):
        return "\n".join(_report_text(x.get("text", "") if isinstance(x, dict) else x)
                         for x in resp)
    return str(resp or "")


FEED_MAX_CHARS = 4000


def _feed_news() -> str | None:
    """The card feed ($CRC_CARDS_NEXT) when its text changed since it was last
    announced (its `.seen` file holds that text's hash; the finder writes it
    for the round's first feed, which the prompt already points at)."""
    import hashlib
    import os
    path = os.environ.get("CRC_CARDS_NEXT")
    if not path:
        return None
    try:
        text = open(path, errors="replace").read()
        h = hashlib.sha256(text.encode()).hexdigest()
        seen = path + ".seen"
        if os.path.exists(seen) and open(seen).read().strip() == h:
            return None
        with open(seen, "w") as f:
            f.write(h)
    except OSError:
        return None
    if "No further cards now." in text:
        return None
    return ("The card feed has new cards (" + path + "); take them once the cards you have "
            "are dispatched, the same way:\n" + text[:FEED_MAX_CHARS])


def escalate_main(argv=None) -> int:
    """PostToolUse on Agent/Task in the orchestrating thread: a card-worker
    report that is not `STATUS: SETTLED` (including one with no STATUS line)
    gets the escalation rule back as context, right where the orchestrator
    reviews it. Logged to $CRC_ORCHESTRATE_LOG as an `escalation_due` line.
    After any worker's result it also brings the card feed's text when that
    changed: told only where the feed file is, the orchestrator seldom reads
    it. Never blocks."""
    import os
    import re
    import time
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    if ev.get("agent_id"):
        return 0                      # a subagent's own dispatch
    if str(ev.get("tool_name") or "") not in ("Agent", "Task"):
        return 0
    news = _feed_news()
    kind = str((ev.get("tool_input") or {}).get("subagent_type") or "")
    if _background():
        kind = ""                     # a launch: the report comes at SubagentStop
    found = re.findall(r"STATUS:\s*(SETTLED|UNSETTLED)",
                       _report_text(ev.get("tool_response")) if kind == "card-worker" else "")
    if kind != "card-worker" or (found and found[-1] == "SETTLED"):
        if news:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                                     "additionalContext": news}}))
        return 0
    why = "it says UNSETTLED" if found else "it has no STATUS line"
    if _pending_path():
        ti = ev.get("tool_input") or {}
        _pending_save(_pending_load() + [{"desc": str(ti.get("description") or "")[:120],
                                          "card": str(ti.get("prompt") or "")[:300],
                                          "refusals": 0}])
    log = os.environ.get("CRC_ORCHESTRATE_LOG")
    if log:
        try:
            with open(log, "a") as f:
                f.write(json.dumps({"ts": round(time.time(), 1), "session": ev.get("session_id"),
                                    "event": "escalation_due", "subagent_type": kind,
                                    "status": found[-1] if found else None}) + "\n")
        except OSError:
            pass
    ctx = ESCALATE.format(kind=kind, why=why) + ("\n\n" + news if news else "")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                             "additionalContext": ctx}}))
    return 0

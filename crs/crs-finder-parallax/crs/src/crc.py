"""The finder's cc-fuzzer + cull loop (cc_fuzzer_crc adapter).

Boot (after runtime.boot-equivalent steps in run_crs.main):
  1. download the debug, codeql and cull build outputs
  2. make the cc-fuzzer campaign (/work/cc-fuzzer) with the finder profile
  3. cull: `cull check` + intake of the build-phase full scan, re-ranked
     against the diff first in delta mode (`cull rerank --diff`, no CodeQL).
     Without a build-phase scan (deferred with CRC_CULL_PHASE=run, or failed),
     the scan runs here in the background (`_cull_scan`)
  4. start libFuzzer ourselves (fixed -seed, cull's input hints as -dict),
     writing crashes to the candidates dir, never to /artifacts/povs
  5. start the promoter thread: every candidate is triaged (crs.triage with
     libCRS run-pov as the oracle) and only `should_submit` PoVs are promoted

Then model rounds: each one guarded by the budget, capped with
--max-budget-usd, handed the next cull cards, and recorded in the ledger.
Before each round cull re-ranks against the triage feedback so far
(`cull rerank --feedback`): confirmed candidates leave the list.
When the budget is gone (local guard or LiteLLM's refusal), or the provider
declines CRC_MAX_POLICY_REFUSALS rounds in a row under its usage policy, the
rounds stop and the fuzzer + promoter keep going until the container is stopped.
With CRC_ROUND_MODEL set, a round that model declines under a guardrail is run
again at once on the fallback model (CRC_FALLBACK_MODEL) instead.
A round that reaches no model, or errors out within seconds, keeps its cards
and backs off (60 s doubling to 900 s) instead of restarting at once.
"""
from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from langchain_core.messages import HumanMessage

from cc_fuzzer_core import errors
from cc_fuzzer_core import stoprules
from cc_fuzzer_core import sweep as cc_sweep
from cc_fuzzer_crc import budget as crc_budget
from cc_fuzzer_crc import campaign as crc_campaign
from cc_fuzzer_crc import (basecheck, cardsweep, cullflow, devnull, gatehook, hosthooks, paths, profile, promote,
                           report, rounddigest, scoring)

from crs.src import bootfacts, prompts
from crs.src.claude_node import ClaudeCodeNode

logger = logging.getLogger("crs.crc")

CAP_USD = float(os.environ.get("CRC_FIND_CAP_USD", "50"))
RESERVE = float(os.environ.get("CRC_RESERVE", "0.12"))
ROUND_USD = float(os.environ.get("CRC_ROUND_USD", "8"))
ROUND_TIMEOUT_S = int(os.environ.get("CRC_ROUND_TIMEOUT_S", "3600"))
# consecutive usage-policy refusals after which the model rounds stop
MAX_POLICY_REFUSALS = int(os.environ.get("CRC_MAX_POLICY_REFUSALS", "3"))
# an errored round shorter than this did no work, whatever it was billed
QUICK_ERROR_S = 30
WATCH_INTERVAL_S = 5
# a candidate whose triage raised (an infrastructure failure, not a verdict)
# is retried this many times, TRIAGE_RETRY_S x attempt apart
TRIAGE_RETRIES = 3
TRIAGE_RETRY_S = 30
# delta: every changed sink in the diff gets a verdict before a round may end
# (cc_fuzzer_core.sweep, a Stop hook). A planted bug can share its hunk with
# other flaws, so a crash on one changed line does not mean the line next to it
# was examined. Verdicts count as progress for the stall and dry-round stops.
# Default on; CRC_SWEEP=0 = off.
SWEEP_ENV = "CRC_SWEEP"
# Evidence kept while the run goes, not only at exit: the run timeout kills the
# container, so a bundle written only at exit can be missing or truncated.
# After each round the bundle is refreshed as crc-report-latest, and at most
# every COVERAGE_EVERY_S the corpus is replayed through the coverage build for
# the functions the harness executed (executed-functions/v1, in the bundle).
COVERAGE_EVERY_S = int(os.environ.get("CRC_COVERAGE_EVERY_S", "1800"))
# delta: if nothing was submitted CRC_FALLBACK_AFTER_S (default 2400) after
# boot, submit the best crash sites withheld for delta relevance
# (promote.fallback). No run timeout reaches the container, so set this to ~70%
# of the finder's run time. Default on; CRC_DELTA_FALLBACK=0 = off.
FALLBACK_ENV, FALLBACK_AFTER_ENV = "CRC_DELTA_FALLBACK", "CRC_FALLBACK_AFTER_S"
# inputs a round left in its work dir are triaged too (see _harvest_inputs)
HARVEST_MAX, HARVEST_MAX_BYTES = 64, 1 << 20
# Every input a round wrote (its seeds/ included) is coverage-merged into the
# live corpus after the round, at most this many (CRC_FEED_INPUTS=0 = off). The
# harvest skips seed directories and the model does not always run add-seeds,
# so without this, well-formed inputs the model built never reach the fuzzer.
FEED_MAX = 256
_NOT_INPUT = (".py", ".c", ".cc", ".cpp", ".h", ".md", ".txt", ".json", ".jsonl", ".log",
              ".out", ".sh", ".diff", ".patch", ".sarif", ".yaml", ".yml", ".dict", ".options",
              ".zip", ".tar", ".gz", ".html")
# Once a bug has been found, this many model rounds in a row that promote no
# new stack end the model rounds (the fuzzer and promoter go on). Neither the
# CRS nor the agent knows how many bugs a target has, and once the fuzzer has
# found them all, further rounds only re-find them. 0 = never stop early.
# Default: 2 in delta mode (a delta's bug is in what it changed, and the stall
# stop already ends a round that finds nothing new), 3 in full mode.
DRY_ROUNDS_ENV = "CRC_DRY_ROUNDS"
# The stop decisions live in cc_fuzzer_core.stoprules. parity = the rules
# above (the default); evidence = open delta targets keep rounds from counting
# dry and double the stall, and stopped rounds reopen on new evidence (a new
# stack, or 5% corpus growth) at most CRC_REOPEN_MAX times.
STEP_POLICY_ENV = "CRC_STEP_POLICY"
REOPEN_MAX = int(os.environ.get("CRC_REOPEN_MAX", "2"))
# Exit cleanly once the model rounds have stopped and nothing (no new stack,
# no corpus growth) has happened for this long, after CRC_MIN_RUN_S.
# 0 = never (the default: whether an early exit helps depends on how the
# platform schedules runs). `oss-crs run` ends the run when the finder exits.
GIVE_UP_AFTER_S = float(os.environ.get("CRC_GIVE_UP_AFTER_S", "0"))
MIN_RUN_S = float(os.environ.get("CRC_MIN_RUN_S", "7200"))
# Once a bug is known, a model round that goes this many seconds without a
# new stack (by anyone) ends early. A delta's bug is in what it changed: once
# the changed function's crash sites are found, the rest of the round tends to
# go to files the diff never touched. 0 = off. Default: 300 in delta mode, off
# in full.
STALL_ENV = "CRC_STALL_S"
# ...but never before the round has run this long. A round starts fresh and
# re-reads the diff and the code first: with the bug known from round 1, a
# 300 s stall alone would end every later delta round before it ran one input.
# Default 900 (stoprules' default); 0 = the stall alone.
MIN_ROUND_ENV = "CRC_MIN_ROUND_S"
# A round the finder kills (stall, cap, timeout) never writes its notes, so the
# next round would re-read the diff from scratch. The killed session is
# resumed for one short turn that writes them: at most CRC_WRAPUP_TURNS
# turns, CRC_WRAPUP_S seconds and CRC_WRAPUP_USD. CRC_WRAPUP_S=0 = off.
WRAPUP_S = int(os.environ.get("CRC_WRAPUP_S", "180"))
WRAPUP_TURNS = int(os.environ.get("CRC_WRAPUP_TURNS", "6"))
WRAPUP_USD = float(os.environ.get("CRC_WRAPUP_USD", "0.5"))
# The wrap-up has no tools (`--tools ""`): it answers with its notes as text and
# the finder appends them. Given tools, the model goes on investigating (Bash
# despite "do not investigate further", then Read once Bash is denied) and
# reaches its turn limit with no notes.
# CRC_ORCHESTRATE=1: the round's top-level thread orchestrates. It reads, plans,
# dispatches one `card-worker` subagent per card (CRC_WORKERS_MAX at a time)
# and reviews their reports; its Bash, Write and Edit are refused
# (crc-orchestrate-gate) except Write/Edit of its notes, and every subagent is
# told what its report must hold (crc-worker-brief). A single thread doing all
# the work makes hundreds of Bash calls, compacts often and does not delegate
# on its own. CRC_WORKER_MODEL picks the workers' model by alias (opus,
# sonnet); unset, `inherit`, or `sonnet` with CRC_WORKER_MODEL_PINNED=0
# (prompts.worker_model). 0 / unset = off.
ORCHESTRATE_ENV = "CRC_ORCHESTRATE"
WORKERS_MAX = int(os.environ.get("CRC_WORKERS_MAX", "3"))
# Orchestrated rounds run their workers in the background. With foreground
# workers the orchestrator stops dispatching once it sits in one deep-worker's
# Agent call, often to the end of the round. A background dispatch returns at
# once and the CLI wakes the orchestrator with each report, so it dispatches
# the next card while a deep-worker works. Bash stays foreground (the gate
# strips its run_in_background); the gate keeps at most CRC_WORKERS_MAX
# card-workers and DEEP_PARALLEL (cc_fuzzer_crc.hosthooks) deep-workers
# running and refuses dispatches past the round's time limit.
# CRC_WORKERS_BACKGROUND=0 runs them in the foreground.
WORKERS_BACKGROUND = os.environ.get("CRC_WORKERS_BACKGROUND", "1") != "0"
# A subagent that ends at its turn limit fires no SubagentStop, so its report
# is never checked there. The CLI's own end event is; this long after it the
# hook's stop has landed if there is one.
WORKER_END_CHECK_S = 10.0
# A deep-worker (crs/agents/deep-worker.md) takes one hard candidate as long as
# it needs; under the stall rule alone a round would end while it works on a
# multi-stage input, with no report. While a deep-worker runs, the round
# counts as making progress, for at most CRC_DEEP_MAX_S per worker; the round's
# own timeout and spend cap still apply.
DEEP_MAX_S = int(os.environ.get("CRC_DEEP_MAX_S", "2700"))
# Every worker keeps its round open, not only a deep-worker: card-workers take
# 25-40 min, longer than the stall rule allows, and a round that ends under
# them never reviews their reports or escalates. A worker counts as progress
# for at most CRC_WORKER_MAX_S (a deep-worker: CRC_DEEP_MAX_S), and past the
# round's time limit the round runs on while one works, for at most
# CRC_WORKER_GRACE_S more. The spend caps still apply.
WORKER_MAX_S = int(os.environ.get("CRC_WORKER_MAX_S", "1500"))
WORKER_GRACE_S = int(os.environ.get("CRC_WORKER_GRACE_S", "1200"))
WORKERS_LOG = "workers.jsonl"
# Each worker keeps {work_dir}/worker-notes/<id>.md as it goes. A worker still
# running when its round ends leaves no report; the tail of each notes file
# the round wrote goes into notes.md, so the next round starts from it.
WORKER_NOTES = "worker-notes"
# The next cards while a round runs. A round that stays open for its workers
# can run over an hour, and cards chosen only at its start would hold back the
# rare-class cards that become eligible once the delta sweep completes. While
# orchestrating, {work_dir}/cards-next.md holds the next cards: written at the
# round's start, rewritten when the sweep completes and every
# CRC_FEED_REFRESH_S. Fed cards a worker took count as worked; ones nobody
# took cost nothing.
CARDS_NEXT = "cards-next.md"
# full mode: the card sweep's scores for the head of the queue (cardsweep)
CARD_SWEEP = "cull/card-sweep.json"
# How long round 1 waits for a running card sweep (default 900 s). An
# orchestrated run is one round, so a round 1 that starts before the sweep
# lands never takes the cards the sweep puts first.
CARD_SWEEP_WAIT_ENV = "CRC_CARD_SWEEP_WAIT_S"
# ...and on to this (default 1500 s) while some window has been answered: a
# sweep whose windows answer slowly can land minutes after the first limit. A
# sweep with no window answered stops at the first limit.
CARD_SWEEP_WAIT_MAX_ENV = "CRC_CARD_SWEEP_WAIT_MAX_S"
# the wide stage of the sweep, after the head (see _wide_sweep)
CARD_SWEEP_WIDE_N_ENV, CARD_SWEEP_WIDE_JOBS_ENV = "CRC_CARD_SWEEP_WIDE_N", "CRC_CARD_SWEEP_WIDE_JOBS"
WIDE_CHUNK = 100
# Diagnostic only; leave unset in normal runs: comma-separated function names
# whose best card goes to the head of the queue, in the order given, so a run
# measures what workers make of known cards with the ranking taken out.
# Unset: the queue is unchanged
EVAL_PIN_ENV = "CRC_EVAL_PIN"


def watch_batch(pending: list, seen: dict) -> list:
    """The candidates one watch pass looks at. A small backlog: all of them,
    oldest first. Past WATCH_BATCH unseen: the newest half-batch and a random
    half-batch of the older ones, then the pass ends and the directory is
    listed again. A fuzzer can write crash artifacts faster than a pass
    screens them (~3 a second against ~1), and oldest-first alone would
    screen a new bug only after the run ended."""
    unseen = [p for p in pending if p.name not in seen]
    if len(unseen) <= WATCH_BATCH:
        return pending
    import random
    half = WATCH_BATCH // 2
    older = unseen[:-half]
    return random.sample(older, min(half, len(older))) + unseen[-half:][::-1]


def eval_pin(queue: list) -> list:
    """`queue` with the first card of each $CRC_EVAL_PIN function moved to the
    head (in the pin's order); unchanged when the variable is unset."""
    names = [n.strip() for n in (os.environ.get(EVAL_PIN_ENV) or "").split(",") if n.strip()]
    if not names:
        return queue
    head = []
    for n in names:
        c = next((c for c in queue if c.get("function") == n and c not in head), None)
        if c is not None:
            head.append(c)
    return head + [c for c in queue if c not in head]
# The coverage frontier of each card, at the round's start: the branch on the
# way to a sink that corpus inputs reach but never take is the next thing a
# worker's input must get past. crs.tools.frontier computes it from the
# coverage build's counts; CRC_FRONTIER=0 turns it off, CRC_FRONTIER_TIMEOUT_S
# bounds the replay.
FRONTIER_ENV = "CRC_FRONTIER"
FRONTIER_TIMEOUT_S = int(os.environ.get("CRC_FRONTIER_TIMEOUT_S", "240"))
# candidates one promoter pass takes from a large backlog (watch_batch)
WATCH_BATCH = 64
# a fuzzer with no coverage after this long is reported (WARNING)
FUZZER_DEAD_S = 300
FEED_POLL_S = float(os.environ.get("CRC_FEED_POLL_S", "60"))
FEED_REFRESH_S = float(os.environ.get("CRC_FEED_REFRESH_S", "900"))
WORKER_NOTES_TAIL = 1500


def orchestrating() -> bool:
    return os.environ.get(ORCHESTRATE_ENV, "0") == "1"


def _cost_ratio(deep: str, fast: str) -> int | None:
    """How many times the strong model's token price is the fast one's, from
    profile.PRICING (longest key contained in the id), or None."""
    def price(model):
        m = (model or "").lower()
        keys = [k for k in profile.PRICING if k in m]
        if not keys:
            return None
        p = profile.PRICING[max(keys, key=len)]
        return (p["input_per_mtok"] + p["output_per_mtok"]) / 2
    a, b = price(deep), price(fast)
    return round(a / b) if a and b and a > b else None


# how much of a round's stream log the guardrail check reads
GUARDRAIL_TAIL = 65536
# A card the model leaves untouched comes back next round, at most this many times.
CARD_SKIPS_MAX = 2
# The rounds' model. Unset, rounds run on the CLI's default (ANTHROPIC_MODEL).
# Set to a stronger model the gateway serves (claude-opus-5), each round
# runs on it with CRC_FALLBACK_MODEL (default ANTHROPIC_MODEL) as the CLI's
# --fallback-model: a round model the gateway does not serve, or an overloaded
# one, switches to the fallback within the round (the pinned CLI does so on a
# 400 "Invalid model name"). A round the round model declines under a
# guardrail does not stop the model rounds: its cards run again at once on the
# fallback, and the next round tries the round model again. After
# CRC_ROUND_MODEL_REFUSALS declined rounds the fallback runs the rest.
ROUND_MODEL_ENV, FALLBACK_MODEL_ENV = "CRC_ROUND_MODEL", "CRC_FALLBACK_MODEL"
ROUND_MODEL_REFUSALS = int(os.environ.get("CRC_ROUND_MODEL_REFUSALS", "2"))
# One line per governor nudge (cc_fuzzer_crc.hosthooks), in the work dir.
GOVERNOR_LOG = "governor.jsonl"
# The cull scan, when the build phase deferred it (compile_codeql's default):
# it runs here in the background while the fuzzer already works. It shares
# the cores with the fuzzer, so it gets half of them; CULL_BUDGET_S bounds it.
CULL_SCAN_DIR = "cull-scan"
# nothing to reach (no network), nobody to ask, nothing to schedule
DISALLOWED_TOOLS = ("WebFetch", "WebSearch", "AskUserQuestion", "CronCreate", "CronDelete",
                    "CronList", "ScheduleWakeup", "Workflow", "EnterWorktree", "ExitWorktree",
                    # Claude Code 2.1.285+ tools of no use in a sealed container; each
                    # tool's schema is re-sent with every request
                    "DesignSync", "SendMessage", "ListAgents", "ReportFindings")
# libFuzzer artifacts that can never score: a leak (the scorer replays with
# -detect_leaks=0) and slow-unit-*, which is not a crash artifact at all.
_SKIP_PREFIXES = ("leak-", "slow-unit-")
# timeout-* and oom-* ARE crashes for the scorer on most harnesses, so
# they go to the promoter when this run can submit them. A target with slow
# code writes many (lcms: 205 timeouts in 85 min) and replaying one costs a
# whole timeout, so only this many are looked at in a run.
_HEAVY_PREFIXES = ("timeout-", "oom-")
HEAVY_CANDIDATES = int(os.environ.get("CRC_HANG_OOM_CANDIDATES", "12"))


def cull_extra() -> list:
    """cull's extra candidate packs, as compile_codeql runs them: CRC_CULL_EXTRA,
    space-separated names of packs in cull's home (its lock) or local paths;
    default none. cull-core has no built-in `redos` set: ship it as a pack
    (CULL_PACKS) and name it here. Offline, an unknown name exits 2."""
    return os.environ.get("CRC_CULL_EXTRA", "").split()


def _cards_worked(batch: list, log: Path) -> list:
    """The cards whose function the model named in the round (its text or tool
    calls); the others were not worked and may come back (CARD_SKIPS_MAX). With
    the queue spread over functions, a round of ten cards often ends before the
    last ones. Unreadable log: all count as worked."""
    try:
        said = []
        with open(log, errors="replace") as f:
            for line in f:
                if '"type":"assistant"' in line or '"type": "assistant"' in line:
                    said.append(line)
        text = "".join(said)
    except OSError:
        return list(batch)
    return [c for c in batch if not c.get("function") or c["function"] in text]


def _session_of(log: Path) -> str | None:
    """The session id from a stream log's first event (a killed round has no
    result event to take it from)."""
    try:
        with open(log) as f:
            for line in f:
                if '"session_id"' in line:
                    return json.loads(line).get("session_id")
    except (OSError, ValueError):
        return None
    return None


def apply_fuzz_mode(harness: str) -> str:
    """CRC_FUZZ_MODE=extended opens the harness-scope gate (CRC_HARNESS_SCOPE=any)
    unless that was set explicitly: other harnesses and the agent's own drivers
    are allowed for discovery, and the promoter still replays every candidate
    on the designated harness. Returns the mode."""
    mode = prompts.fuzz_mode()
    if mode == "extended" and "CRC_HARNESS_SCOPE" not in os.environ:
        os.environ["CRC_HARNESS_SCOPE"] = "any"
        logger.info("CRC_FUZZ_MODE=extended: other harnesses allowed for discovery; "
                    "PoVs still count only on %s", harness)
    return mode


class _Stall:
    """`should_stop` for one round: a reason once `stall_s` seconds pass with
    no new stack, counted from the round's start or its latest new stack.
    Never before a first bug is known. `progress` (a count that grows) is
    other progress that resets the clock too: delta sweep verdicts. `due`
    (round_s, idle_s) -> bool decides once a bug is known (the stop policy's
    stall_due, which also holds the round's minimum length); by default the
    stall alone."""

    def __init__(self, known, stall_s: float, *, poll_s: float = 15.0, progress=None, due=None):
        self.known, self.stall_s, self.poll_s = known, stall_s, poll_s
        self.progress = progress or (lambda: 0)
        self.due = due or (lambda round_s, idle_s: idle_s >= stall_s)
        self.seen = set(known())
        self.done = self.progress()
        self.since = self.t0 = time.monotonic()
        self._next = self.since + poll_s

    def __call__(self) -> str | None:
        now = time.monotonic()
        if now < self._next:
            return None
        self._next = now + self.poll_s
        cur, done = set(self.known()), self.progress()
        if cur - self.seen or done > self.done:
            self.seen, self.done, self.since = cur | self.seen, max(done, self.done), now
            return None
        if self.seen and self.due(now - self.t0, now - self.since):
            return (f"no new bug for {now - self.since:.0f}s ({len(self.seen)} known, "
                    f"round {now - self.t0:.0f}s)")
        return None


@dataclass
class _Models:
    """Which model runs the next round (ROUND_MODEL_ENV above). `primary` None
    = the CLI's default; no `fallback` = nothing to fall back to."""
    primary: str | None = None
    fallback: str | None = None
    max_refusals: int = ROUND_MODEL_REFUSALS
    refusals: int = 0           # rounds the primary declined
    retry: bool = False         # the next round re-runs declined cards on the fallback

    @classmethod
    def from_env(cls) -> "_Models":
        primary = os.environ.get(ROUND_MODEL_ENV, "").strip() or None
        fallback = (os.environ.get(FALLBACK_MODEL_ENV, "").strip()
                    or os.environ.get("ANTHROPIC_MODEL", "").strip() or None)
        if primary is None or fallback == primary:
            fallback = None
        return cls(primary=primary, fallback=fallback, max_refusals=ROUND_MODEL_REFUSALS)

    @property
    def armed(self) -> bool:
        return self.primary is not None and self.fallback is not None

    def pick(self) -> tuple[str | None, list]:
        """The next round's model and the CLI arguments that go with it."""
        if not self.armed:
            return self.primary, []
        if self.retry or self.refusals >= self.max_refusals:
            return self.fallback, []
        return self.primary, ["--fallback-model", self.fallback]

    def declined(self, model: str | None) -> bool:
        """The round on `model` was declined under a guardrail. True when the
        fallback takes its cards next; False leaves it to the policy-refusal
        rule (the fallback itself declined, or there is none)."""
        if not self.armed or model != self.primary:
            return False
        self.refusals += 1
        self.retry = True
        return True

    def ran(self, model: str | None) -> None:
        if model == self.fallback:
            self.retry = False


@dataclass
class Finder:
    crs: object
    harness: str
    source_dir: Path
    work_dir: Path
    diffs: list = field(default_factory=list)
    delta: bool = False
    c: object = None
    cfg: dict = field(default_factory=dict)
    promoter: object = None
    budget: object = None
    done: list = field(default_factory=list)
    promoted: list = field(default_factory=list)
    settings_path: Path | None = None
    sweep_path: Path | None = None
    _coverage_at: float = 0.0
    _coverage_thread: object = None
    # timeout-*/oom-* artifacts already handed to the promoter (HEAVY_CANDIDATES)
    _heavy_seen: set = field(default_factory=set)
    # the source tree's sample inputs are merged into the corpus once a run
    _source_seeded: bool = False
    # the stop policy (stoprules) and what the rounds need to be reopened
    steps: object = None
    # candidate_id -> rounds its card went untouched (CARD_SKIPS_MAX)
    _card_skips: dict = field(default_factory=dict)
    _role: str = ""
    _base: str = ""
    # rounds are numbered across reopenings: a reopened run must not overwrite
    # round001's log and prompt, or reuse its ledger call id
    _round_i: int = 0
    _t_boot: float = field(default_factory=time.monotonic)
    # facts for the model computed without one (bootfacts), and the cull cards
    # the latest round worked, which are the full-scan targets
    facts: object = None
    _cards_batch: list = field(default_factory=list)
    # cross-round memory: what each round did (rounddigest), and the agent's notes
    digests: list = field(default_factory=list)
    NOTES = "notes.md"
    ranking: object = None
    _card_sweep_started: bool = False
    _card_sweep_done: threading.Event = field(default_factory=threading.Event)
    _card_sweep_progress: dict = field(default_factory=dict)
    stop: threading.Event = field(default_factory=threading.Event)
    max_budget_flag: bool = True
    # the rounds' model and its fallback (ROUND_MODEL_ENV), kept across reopenings
    models: _Models | None = None

    # ------------------------------------------------------------------ boot
    def _download(self, key: str, dst: Path) -> bool:
        try:
            self.crs.download_build_output(key, dst)
            return True
        except Exception as e:  # noqa: BLE001 - every extra output is optional
            logger.warning("build output %s unavailable: %s", key, e)
            return False

    def boot(self) -> None:
        devnull.guard()     # a target that deletes /dev/null breaks every replay
        os.environ["CRC_HARNESS"] = self.harness    # the gate hook's harness scope
        apply_fuzz_mode(self.harness)
        self._download("debug", paths.DEBUG_BUILD)
        self._download("codeql", paths.CODEQL_DB)
        self._download("cull", paths.CULL_OUT)
        paths.POV_CANDIDATES.mkdir(parents=True, exist_ok=True)
        os.environ["CRS_POV_DIR"] = str(paths.POV_CANDIDATES)   # crs-fuzz writes here
        diff = self.diffs[0] if self.diffs else None
        if diff:
            os.environ["CRC_DELTA_DIFF"] = str(diff)
            # the pre-delta build the promoter replays out-of-diff crashes on
            basecheck.start(diff)

        self.cfg = profile.finder(delta=self.delta)
        self.c = crc_campaign.ensure(self.cfg)
        self.budget = crc_budget.Budget(self.c, "find", CAP_USD, RESERVE)
        stop = []
        if diff and self.delta and os.environ.get(SWEEP_ENV, "1") != "0":
            self.sweep_path = self._init_sweep(Path(diff))
            stop = [f"crc-sweep-gate --file {shlex.quote(str(self.sweep_path))}"]
        if orchestrating():
            # the one file the orchestrating thread writes itself
            os.environ["CRC_ORCHESTRATOR_WRITABLE"] = str(self.work_dir / self.NOTES)
            (self.work_dir / WORKER_NOTES).mkdir(parents=True, exist_ok=True)
            # every dispatch, one line each (how much the round delegated)
            os.environ["CRC_ORCHESTRATE_LOG"] = str(self.work_dir / "orchestrate.jsonl")
            # each subagent's start and stop (crc-worker-brief / crc-worker-stop)
            os.environ["CRC_WORKERS_LOG"] = str(self.work_dir / WORKERS_LOG)
            # the card feed, which crc-escalate brings to the orchestrator when it changes
            os.environ["CRC_CARDS_NEXT"] = str(self.work_dir / CARDS_NEXT)
            # cards whose report was not SETTLED, waiting for a deep-worker (crc-escalate,
            # crc-orchestrate-gate); they carry over to the next round
            os.environ["CRC_ESCALATIONS"] = str(self.work_dir / "escalations.json")
            # the gate appends crs-frontier's facts to worker dispatches
            if os.environ.get(FRONTIER_ENV, "1") != "0":
                os.environ.setdefault("CRC_DISPATCH_FACTS", "1")
        self.settings_path = gatehook.write_settings(
            self.work_dir / "crc-settings.json", stop_commands=stop,
            governor=os.environ.get("CRC_GOVERNOR_READS", "") != "0",
            orchestrate=orchestrating())
        # the governor hook logs each nudge here; rounds report how many they got
        os.environ[hosthooks.GOVERNOR_LOG_ENV] = str(self.work_dir / GOVERNOR_LOG)

        sarif = cullflow.find_sarif()
        if sarif:
            self._take_ranking(sarif, diff)
        elif paths.CODEQL_DB.is_dir() and shutil.which("cull"):
            # the build scans by default; this is the fallback (it failed, or
            # CRC_CULL_PHASE=run deferred it)
            logger.info("no build-phase cull output; scanning %s in the background",
                        paths.CODEQL_DB)
            threading.Thread(target=self._cull_scan, args=(diff,), name="crc-cull-scan",
                             daemon=True).start()
        else:
            logger.info("no cull output and no CodeQL database or cull; running without cull")

        self.promoter = promote.Promoter(
            harness=self.harness, config=self.cfg, campaign=self.c, delta_diff=diff,
            intake=lambda: cullflow.latest_intake(self.c),
            on_result=self._on_result)
        threading.Thread(target=self._watch, name="crc-promoter", daemon=True).start()
        if self.delta and os.environ.get(FALLBACK_ENV, "1") != "0":
            threading.Thread(target=self._fallback, name="crc-delta-fallback",
                             daemon=True).start()
        self._start_fuzzer()
        if bootfacts.enabled() and paths.CODEQL_DB.is_dir():
            self.facts = bootfacts.Facts(self.work_dir, self.harness)
            bootfacts.start_worker(self.facts, self._fact_targets, self.stop, every_s=15)

    def _fact_targets(self) -> list:
        """Delta: the sweep's open items in code. Full scan: the cards in play."""
        if self.sweep_path is not None:
            try:
                ts = bootfacts.from_sweep(cc_sweep.load(self.sweep_path))
                if ts:
                    return ts
            except Exception:  # noqa: BLE001
                logger.debug("sweep unreadable for facts", exc_info=True)
        return bootfacts.from_cards(self._cards_batch)

    def _cull_chains(self) -> dict:
        """function -> a harness call chain from cull's candidates (fills in
        where the CodeQL call graph misses a dispatch; see bootfacts)."""
        try:
            doc = cullflow.latest_intake(self.c) if self.c is not None else None
        except Exception:  # noqa: BLE001 - facts render without them
            return {}
        out = {}
        for c in (doc or {}).get("candidates") or []:
            ch = c.get("call_chain")
            fn = c.get("function")
            if fn and isinstance(ch, list) and len(ch) > 1 and fn not in out:
                out[fn] = [str(x) for x in ch]
        return out

    def _coverage_json(self) -> Path:
        return paths.crc_dir() / "coverage" / f"{self.harness}.functions.json"

    def _init_sweep(self, diff: Path) -> Path:
        """The delta sweep checklist, kept across rounds (and restarts)."""
        path = paths.crc_dir() / cc_sweep.FILENAME
        if not path.is_file():
            # the source tree: a macro call's item carries the macro's expansion
            cc_sweep.save(cc_sweep.build(diff.read_text(errors="replace"), source=str(diff),
                                         src_root=self.source_dir), path)
        os.environ[cc_sweep.SWEEP_FILE_ENV] = str(path)    # the agent's `cc-fuzzer sweep`
        # `unreachable` for a function the fuzzer executes then needs an input
        os.environ[cc_sweep.COVERAGE_ENV] = str(self._coverage_json())
        doc = cc_sweep.load(path)
        logger.info("delta sweep: %d items, %d open (%s)", len(cc_sweep.required(doc)),
                    len(cc_sweep.open_items(doc)), path)
        return path

    def _sweep_done(self) -> int:
        """Verdicts recorded so far (0 without a sweep)."""
        if self.sweep_path is None:
            return 0
        try:
            doc = cc_sweep.load(self.sweep_path)
        except Exception:  # noqa: BLE001 - advisory
            return 0
        return len(cc_sweep.required(doc)) - len(cc_sweep.open_items(doc))

    def _fallback(self) -> None:
        after = float(os.environ.get(FALLBACK_AFTER_ENV) or 2400)
        if self.stop.wait(after):
            return
        try:
            sent = promote.fallback(self.harness)
        except Exception:  # noqa: BLE001 - the fallback never stops the run
            logger.exception("delta fallback failed")
            return
        if sent:
            logger.warning("delta fallback submitted %d withheld crash site(s) after %.0fs",
                           len(sent), after)

    def _take_ranking(self, sarif: Path, diff) -> None:
        ranking = cullflow.Ranking(self.c, self.cfg, base=sarif,
                                   work=self.work_dir / "cull", diff=diff)
        ranking.refresh(with_feedback=False)
        self.ranking = ranking
        self._start_card_sweep()

    def _start_card_sweep(self) -> None:
        """Full mode: once a ranking is in, the fast model's first look at the
        head of the queue, beside the rounds (they use cull's order until its
        scores land). Once a run."""
        if self.delta or self._card_sweep_started or not cardsweep.enabled():
            return
        doc = cullflow.latest_intake(self.c)
        if not doc or not doc.get("candidates"):
            return
        self._card_sweep_started = True
        cands = list(doc["candidates"])

        def sweep():
            try:
                cardsweep.run(cands, config=self.cfg, source_root=self.source_dir,
                              out=self.work_dir / CARD_SWEEP, stop=self.stop,
                              progress=self._card_sweep_progress)
            except Exception:  # noqa: BLE001 - the sweep only orders; cull's order stands
                logger.exception("card sweep failed")
            finally:
                self._card_sweep_done.set()
            self._wide_sweep(cands)
        threading.Thread(target=sweep, name="crc-card-sweep", daemon=True).start()

    def _wide_sweep(self, cands: list) -> None:
        """After the head lands, cards CRC_CARD_SWEEP_N+1 (default 100) ..
        CRC_CARD_SWEEP_WIDE_N in chunks of WIDE_CHUNK, at CRC_CARD_SWEEP_WIDE_JOBS
        (default 2) windows at a time, each chunk merged into the sweep file as
        it lands (the card feed takes the new order at its next refresh).
        CRC_CARD_SWEEP_WIDE_N unset or 0 = off. Real bugs can sit at cull
        places 101-1000, past the head. The wide stage runs few windows at
        once: many windows beside the workers can stall a single-core LiteLLM
        proxy."""
        wide = int(os.environ.get(CARD_SWEEP_WIDE_N_ENV) or 0)
        head = int(os.environ.get(cardsweep.N_ENV) or 100)
        jobs = int(os.environ.get(CARD_SWEEP_WIDE_JOBS_ENV) or 2)
        for s in range(head, wide, WIDE_CHUNK):
            if self.stop.is_set():
                return
            try:
                cardsweep.run(cands, config=self.cfg, source_root=self.source_dir,
                              out=self.work_dir / CARD_SWEEP, stop=self.stop,
                              n=min(wide, s + WIDE_CHUNK), start=s, jobs=jobs, merge=True)
            except Exception:  # noqa: BLE001 - the sweep only orders
                logger.exception("wide card sweep failed at card %d", s + 1)
                return

    def _wait_card_sweep(self) -> None:
        """Round 1 starts from the swept order: wait for a running sweep, at
        most CRC_CARD_SWEEP_WAIT_S (900 s: a sweep takes ~230-710 s, and a
        window whose stream is cut short is asked again, which adds
        200-400 s; the fuzzer runs meanwhile), then on to
        CRC_CARD_SWEEP_WAIT_MAX_S (1500 s) if some window has been answered."""
        if not self._card_sweep_started or self._card_sweep_done.is_set():
            return
        t0 = time.monotonic()
        limit = float(os.environ.get(CARD_SWEEP_WAIT_ENV) or 900)
        most = max(limit, float(os.environ.get(CARD_SWEEP_WAIT_MAX_ENV) or 1500))

        def wait(until):
            while not self.stop.is_set() and not self._card_sweep_done.is_set() \
                    and time.monotonic() < until:
                self._card_sweep_done.wait(min(5.0, max(0.0, until - time.monotonic())))
        wait(t0 + limit)
        note = ""
        if not self._card_sweep_done.is_set():
            answered = self._card_sweep_progress.get("answered", 0)
            note = f" ({answered} of {self._card_sweep_progress.get('windows', '?')} windows " \
                   f"answered at {limit:.0f}s)"
            if answered and most > limit:
                wait(t0 + most)
        logger.info("card sweep before round 1: %s after %.0fs%s",
                    "landed" if self._card_sweep_done.is_set() else "not landed (not waiting longer)",
                    time.monotonic() - t0, note)

    def _triage(self) -> dict | None:
        """The card sweep's scores, once they landed (full mode)."""
        return None if self.delta else (cardsweep.load(self.work_dir / CARD_SWEEP) or None)

    def _cull_scan(self, diff) -> None:
        """The scan compile_codeql deferred (CRC_CULL_PHASE=run) or did not
        complete: the same pre-flight, command and database as the build phase,
        at half the cores and RAM. When it lands, its ranking feeds
        the next round's cards and its input hints restart the fuzzer with a
        dictionary (the corpus is kept, so nothing is lost)."""
        out = self.work_dir / CULL_SCAN_DIR
        out.mkdir(parents=True, exist_ok=True)
        t0 = time.monotonic()

        def status(ok: bool, reason: str) -> None:
            (out / "status.json").write_text(json.dumps({
                "schema": "crc-cull-status/v1", "ok": ok, "reason": reason,
                "seconds": round(time.monotonic() - t0), "phase": "run"}))

        cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 4)
        try:
            mem_mb = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1024 * 1024)
        except (ValueError, OSError):
            mem_mb = 16000
        budget = int(os.environ.get("CULL_BUDGET_S") or 4500)
        sarif = out / "full.sarif"
        cmd = ["cull", "scan", "--offline", "--flow-source", "codeql", "--codeql-db", str(paths.CODEQL_DB),
               "--format", "sarif-bug-candidates", "--budget", str(budget),
               "--ram", str(max(2000, min(16000, mem_mb // 2))), "--jobs", str(max(2, cpus // 2)),
               "--disk-cache", str(int(os.environ.get("CULL_DISK_CACHE_MB") or 10000)),
               # flow-steps only adds the codeFlows paths: the ranking, reach
               # tiers, call chains, hints and cards are identical without it
               # (mosquitto: 5733 candidates, 0 differences), at half the time
               "--without", "flow-steps",
               "--quiet", "--exit-zero", "--dropped-out", str(out / "dropped.jsonl"),
               *[a for e in cull_extra() for a in ("--extra-queries", e)],
               "--out", str(sarif), os.environ.get("SRC", "/src")]
        # the home must be complete for an offline scan; say so loudly if not
        try:
            pre = subprocess.run(["cull", "check", "--offline", "--strict"], capture_output=True,
                                 text=True, stdin=subprocess.DEVNULL, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as e:
            logger.error("cull check --offline --strict did not run: %s; running without cull", e)
            status(False, f"pre-flight did not run: {e}")
            return
        if pre.returncode != 0:
            logger.error("cull check --offline --strict failed (exit %s): cull's home %s is "
                         "incomplete; running without cull\n%s", pre.returncode,
                         os.environ.get("CULL_HOME", "(CULL_HOME unset)"),
                         (pre.stderr or pre.stdout)[-2000:])
            status(False, f"pre-flight failed (exit {pre.returncode}): home incomplete")
            return
        try:
            # which cull ran, logged with each scan
            ver = subprocess.run(["cull", "version", "--json"], capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=60)
            logger.info("cull version: %s", (ver.stdout or ver.stderr).strip())
            (out / "version.json").write_text(ver.stdout or ver.stderr)
        except (OSError, subprocess.TimeoutExpired) as e:
            logger.error("cull version --json failed: %s", e)
        try:
            with open(out / "scan.log", "wb") as log:
                rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, timeout=budget + 900).returncode
        except (OSError, subprocess.TimeoutExpired) as e:
            logger.warning("cull scan did not finish: %s; running without cull", e)
            status(False, f"scan did not finish: {e}")
            return
        if rc == 2:
            # usage error, or the offline pre-flight found the home incomplete:
            # the image is broken, so say so loudly with cull's own words
            try:
                tail = (out / "scan.log").read_text(errors="replace")[-2000:]
            except OSError:
                tail = ""
            logger.error("cull scan --offline refused to run (exit 2): cull's home %s is "
                         "incomplete or the scan was misconfigured; running without cull\n%s",
                         os.environ.get("CULL_HOME", "(CULL_HOME unset)"), tail)
            status(False, "scan refused (exit 2): home incomplete or misconfigured")
            return
        if rc != 0 or not sarif.is_file() or not sarif.stat().st_size:
            logger.warning("cull scan failed (exit %s, see %s); running without cull", rc, out)
            status(False, f"scan failed (exit {rc})")
            return
        problems = cullflow.check(sarif)
        if problems:
            sarif.rename(out / "full.rejected.sarif")
            logger.warning("cull check failed: %s; running without cull", problems[:3])
            status(False, "cull check failed")
            return
        status(True, "scanned and checked")
        if self.stop.is_set():
            return
        try:
            self._take_ranking(sarif, diff)
        except Exception:  # noqa: BLE001 - cards are leads; the run goes on without them
            logger.exception("cull intake failed")
            return
        logger.info("cull scan landed after %.0fs; cards from the next round on",
                    time.monotonic() - t0)
        h = cullflow.hints(self.c, self.work_dir / "cull.dict")
        if h and h.get("added") and not self.stop.is_set():
            from crs.tools import fuzzer
            logger.info("restarting the fuzzer with %s cull input hint(s)", h.get("added"))
            fuzzer.stop(self.harness, pov_out=paths.POV_CANDIDATES)
            self._start_fuzzer()

    def _start_fuzzer(self) -> None:
        from crs.tools import fuzzer
        seed = self.cfg["determinism"]["fuzzer_seed"]
        dict_path = self.work_dir / "cull.dict"
        cullflow.hints(self.c, dict_path)
        has_dict = dict_path.is_file() and dict_path.stat().st_size > 0
        try:
            fuzzer.start(self.harness, seconds=0, pov_out=paths.POV_CANDIDATES,
                         dict_path=dict_path if has_dict else None,
                         extra=[f"-seed={seed}"])
        except SystemExit as e:              # require_harness exits on a missing binary
            logger.warning("fuzzer not started: %s", e)
            return
        except Exception:  # noqa: BLE001
            logger.exception("fuzzer not started")
            return
        if not self._source_seeded and os.environ.get("CRC_SOURCE_SEEDS", "1") != "0":
            self._source_seeded = True
            threading.Thread(target=self._seed_from_source, name="source-seeds", daemon=True).start()

    def _seed_from_source(self) -> None:
        """Merge the source tree's sample inputs into the running fuzzer's
        corpus: the harness's own coverage picks which files are inputs."""
        from crs.tools import fuzzer
        t0 = time.monotonic()
        try:
            n, added = fuzzer.seed_from_source(self.harness, self.source_dir)
        except BaseException as e:  # noqa: BLE001 - seeds are a bonus; never stop the run
            logger.warning("source-tree seeds not merged: %s", e)
            return
        logger.info("source-tree seeds: %d candidate file(s), %d added to the corpus (%.0fs)",
                    n, added, time.monotonic() - t0)

    # ------------------------------------------------------------- promoter
    def _on_result(self, summary: dict, export: dict) -> None:
        cullflow.feedback_from_triage(self.c, export)
        if summary.get("promoted"):
            self.promoted.append(summary)

    def _pending(self) -> list[Path]:
        if not paths.POV_CANDIDATES.is_dir():
            return []
        return sorted((p for p in paths.POV_CANDIDATES.iterdir()
                       if p.is_file() and not p.name.startswith(".")
                       and not p.name.endswith(".min")
                       and not p.name.startswith(_SKIP_PREFIXES)
                       and (not p.name.startswith(_HEAVY_PREFIXES) or self._heavy_wanted(p.name))),
                      key=lambda p: p.stat().st_mtime)

    def _heavy_wanted(self, name: str) -> bool:
        """A timeout-*/oom-* artifact goes to the promoter when this run can
        submit that class, for the first HEAVY_CANDIDATES of them."""
        kind = scoring.OOM if name.startswith("oom-") else scoring.HANG
        if not scoring.wanted(kind, delta=self.delta):
            return False
        if name in self._heavy_seen:
            return True
        if len(self._heavy_seen) >= HEAVY_CANDIDATES:
            return False
        self._heavy_seen.add(name)
        logger.info("%s: a %s the scorer would count (%d/%d looked at this run)",
                    name, kind, len(self._heavy_seen), HEAVY_CANDIDATES)
        return True

    def _watch(self) -> None:
        seen: dict = {}
        failed: dict = {}        # name -> (attempts, retry not before)
        while not self.stop.is_set():
            self._watch_once(seen, failed)
            self.stop.wait(WATCH_INTERVAL_S)

    def _watch_once(self, seen: dict, failed: dict) -> None:
        for p in watch_batch(self._pending(), seen):
            try:
                st = p.stat()
            except OSError:
                continue
            key = (st.st_size, st.st_mtime_ns)
            if seen.get(p.name) == key:
                continue
            if time.time() - st.st_mtime < 1:        # still being written
                continue
            n, not_before = failed.get(p.name, (0, 0.0))
            if time.time() < not_before:
                continue
            seen[p.name] = key
            try:
                self.promoter.process(p)
                failed.pop(p.name, None)
            except Exception:  # noqa: BLE001 - one bad candidate never stops the rest
                n += 1
                if n <= TRIAGE_RETRIES:
                    # an exception is the triage failing, not a verdict on the
                    # input (e.g. /dev/null deleted under it): try it again
                    seen.pop(p.name, None)
                    failed[p.name] = (n, time.time() + TRIAGE_RETRY_S * n)
                    logger.exception("triage of %s failed (attempt %d; retrying in %ds)",
                                     p, n, TRIAGE_RETRY_S * n)
                else:
                    logger.exception("triage of %s failed %d times; giving up", p, n)

    # ---------------------------------------------------------------- rounds
    def _next_cards(self) -> tuple[str, list]:
        if self.ranking is not None:
            try:
                self.ranking.refresh()
            except Exception:  # noqa: BLE001 - keep the ranking we have
                logger.exception("cull re-rank failed")
        doc = cullflow.latest_intake(self.c)
        if not doc:
            return "", []
        # the delta sweep complete: rare classes first, once each
        sweep_done = self.sweep_path is not None and self._open_targets() == 0
        r = cullflow.ordered(doc["candidates"], config=self.cfg, done=self.done,
                             budget_remaining=self.budget.fraction_left(), delta=self.delta,
                             sweep_done=sweep_done, triage=self._triage())
        k = int(self.cfg["cull"]["cards_top_k"])
        r["queue"] = eval_pin(r["queue"])
        batch = r["queue"][:k]
        self._cards_batch = list(batch)
        # the sink line and the function's other candidates on each card
        return cullflow.cards(batch, config=self.cfg, top_k=k, source_root=self.source_dir,
                              pool=r["queue"])["text"], batch

    def _feed_cards(self, batch: list, *, seen: bool = False) -> list:
        """Write the cards after `batch` (and after every card done) to
        CARDS_NEXT; returns them. `seen`: mark this text as announced (the
        round's first feed, which its prompt points at), so crc-escalate
        brings only later changes. Never raises."""
        path = self.work_dir / CARDS_NEXT
        try:
            doc = cullflow.latest_intake(self.c)
            if not doc:
                return []
            sweep_done = self.sweep_path is not None and self._open_targets() == 0
            skip = list(self.done) + [c["candidate_id"] for c in batch]
            r = cullflow.ordered(doc["candidates"], config=self.cfg, done=skip,
                                 budget_remaining=self.budget.fraction_left(), delta=self.delta,
                                 sweep_done=sweep_done, triage=self._triage())
            k = int(self.cfg["cull"]["cards_top_k"])
            r["queue"] = eval_pin(r["queue"])
            nxt = r["queue"][:k]
            text = (cullflow.cards(nxt, config=self.cfg, top_k=k, source_root=self.source_dir,
                                   pool=r["queue"])["text"] if nxt else "")
            body = (f"# The next cards"
                    + (" (the delta sweep is complete)" if sweep_done else "") + "\n\n"
                    + (text.strip() or "No further cards now.") + "\n")
            old = path.read_text() if path.is_file() else None
            if body != old:
                path.write_text(body)
            if seen:
                import hashlib
                (self.work_dir / (CARDS_NEXT + ".seen")).write_text(
                    hashlib.sha256(body.encode()).hexdigest())
            return nxt
        except Exception:  # noqa: BLE001 - the feed is a convenience
            logger.warning("card feed failed", exc_info=True)
            return []

    def _card_feed(self, batch: list, log: Path):
        """`should_stop` check for one orchestrated round that keeps CARDS_NEXT
        current; never stops the round. The cards it fed are in its `fed`; a
        refresh leaves out the fed ones a worker has already taken (`log`)."""
        finder = self

        class Feed:
            def __init__(self):
                self.fed = {}
                self.first = True
                self.swept = None
                self.at = self.next = 0.0

            def __call__(self):
                now = time.monotonic()
                if now < self.next:
                    return None
                self.next = now + FEED_POLL_S
                swept = finder.sweep_path is not None and finder._open_targets() == 0
                if self.at and swept == self.swept and now - self.at < FEED_REFRESH_S:
                    return None
                self.swept, self.at = swept, now
                taken = _cards_worked(list(self.fed.values()), log) if self.fed else []
                for c in finder._feed_cards(list(batch) + taken, seen=self.first):
                    self.fed[c["candidate_id"]] = c
                self.first = False
                return None
        return Feed()

    def _frontier_facts(self, batch: list) -> str:
        """Rendered frontier facts for the batch's sinks, or "". Never raises."""
        if os.environ.get(FRONTIER_ENV, "1") == "0" or not batch:
            return ""
        try:
            from crs.tools import frontier
            from crs.tools.common import corpus_dir
            t0 = time.monotonic()
            got = frontier.export_data(self.harness, corpus_dir(self.harness),
                                       timeout=FRONTIER_TIMEOUT_S)
            if got is None:
                return ""
            data, _ = got
            lines, seen = [], set()
            for c in batch:
                path, ln = c.get("path"), c.get("line")
                if not path or not ln or (path, ln) in seen:
                    continue
                seen.add((path, ln))
                lines.append("- " + frontier.render(frontier.frontier(data, path, int(ln))))
            logger.info("frontier facts for %d card sink(s) in %.0fs", len(lines),
                        time.monotonic() - t0)
            return "\n".join(lines)
        except Exception:  # noqa: BLE001 - facts are advisory
            logger.warning("frontier facts failed", exc_info=True)
            return ""

    def _round_prompt(self, base: str, cards: str) -> str:
        parts = [base]
        work = getattr(self, "work_dir", None)
        if work is not None:
            notes = Path(work) / self.NOTES
            memory = rounddigest.render(getattr(self, "digests", []), rounddigest.notes_tail(notes))
            if memory:
                parts += ["", memory]
            parts += ["", f"Keep notes for the rounds after you in {notes}: append one line per "
                          "conclusion (what you ruled out and why, which inputs you tried, what to "
                          "try next). The next round starts fresh and gets this file."]
        if (os.environ.get("SANITIZER") or "").lower() == "undefined":
            parts += ["", "This target is built with UndefinedBehaviorSanitizer "
                          "(-fsanitize=undefined), not ASan. The bugs that count here are "
                          "undefined behaviour: signed integer overflow, invalid shifts, "
                          "division by zero, negation of INT_MIN, out-of-range enum or bool "
                          "loads, misaligned or null pointer use. They are reported as "
                          "`runtime error: ...` and abort the harness; a buffer overflow "
                          "is NOT reported by this build. Look for the arithmetic the "
                          "input controls."]
        if getattr(self, "sweep_path", None) is not None:
            try:
                doc = cc_sweep.load(self.sweep_path)
                if cc_sweep.open_items(doc):
                    parts += ["", "Delta sweep: every changed line that looks like a sink needs a "
                                  "verdict before the round can end, and a crash on one item does "
                                  "not end it: another line of the change may be the bug that "
                                  "counts. Work them in this order; the `delta-sweep` skill has "
                                  "the details.", cc_sweep.show(doc, limit=20)]
            except Exception:  # noqa: BLE001 - the prompt goes out without it
                logger.debug("sweep unreadable", exc_info=True)
        facts = getattr(self, "facts", None)
        if facts is not None:
            try:
                text = facts.render(facts.targets or self._fact_targets(), self._coverage_json(),
                                    chains=self._cull_chains())
                if text:
                    parts += ["", text]
            except Exception:  # noqa: BLE001 - the prompt goes out without them
                logger.debug("boot facts unrenderable", exc_info=True)
        if cards:
            parts += ["", cards.strip(), "",
                      "Work these static candidates first, in order: for each, decide "
                      "whether the harness can reach it and with what input, then craft "
                      "that input. They are leads, not verdicts. Every input you get to a "
                      "candidate's sink, crashing or not, goes to the running fuzzer too: "
                      "collect them in a directory and run `crs-fuzz add-seeds --harness "
                      f"{self.harness} <dir>`, so the fuzzer mutates from there."]
            facts = getattr(self, "_frontier_text", "")
            if facts:
                parts += ["", "Coverage frontier of these cards (the current corpus replayed "
                              "through the coverage build): where it stops on the way to each "
                              "sink. A branch it never takes is the next thing an input must get "
                              "past; `crs-frontier <file:line> --reaching 5` gives the fact for "
                              "any line and corpus inputs that already get that far.", facts]
        if orchestrating():
            parts += ["", "You orchestrate this round. You plan, dispatch and review; "
                          "card-workers do the work. Bash, Write and Edit are refused in this "
                          "thread (except your notes file). Read works, for code, crash reports "
                          "and the files workers name in their reports.",
                      "- Work in two steps, triage then depth. A card-worker triages one card or "
                      "sweep item fast and ends its report with `STATUS: SETTLED` (a verdict with "
                      "its evidence) or `STATUS: UNSETTLED` (the check its furthest input stopped "
                      "at, and the next change to try).",
                      f"- Give each card or sweep item to its own card-worker: Agent(subagent_type="
                      f"\"card-worker\", prompt=...). " + (
                          f"Workers run in the background: a dispatch returns at once, and the "
                          f"worker's report reaches you later as a task notification. Keep "
                          f"{WORKERS_MAX} card-workers running: dispatch that many at the start, "
                          f"and with each report that comes in, dispatch the next card in the "
                          f"same response. While workers run, end your turn rather than wait; "
                          f"each report wakes you." if WORKERS_BACKGROUND else
                          f"Put independent ones in one response so they run in parallel, at "
                          f"most {WORKERS_MAX} at a time."),
                      "- Each worker's prompt holds: the card or item (id, file:line, function), "
                      "what to establish, what the notes above already say about it, and that "
                      "inputs reaching the sink go to the fuzzer with `crs-fuzz add-seeds`.",
                      ("- Review each report as it arrives. " if WORKERS_BACKGROUND else
                       "- Review each report before the next dispatch. ") + "An unreachable or safe "
                      "verdict must name the blocking condition and every place that sets it; "
                      "if it does not, send a worker to check exactly that. A crash: read its "
                      "crc-promote-pov result in the report.",
                      "- code-tracer answers one reachability question cheaply; harness-analyst "
                      "writes seeds for a structured input format.",
                      "- Every UNSETTLED card goes to a deep-worker next: Agent(subagent_type="
                      "\"deep-worker\", prompt=...), one card each, with the card, the "
                      "card-worker's report and its notes file (worker-notes/<id>.md). That is "
                      "the rule, not an option: "
                      "skip it only for a card a report has since settled. A report with no "
                      "STATUS line counts as UNSETTLED. At most two deep-workers at a time; "
                      "queue the rest in your notes for the next ones.",
                      "- Send each deep-worker in the same response as the next card-workers, so "
                      "triage goes on while it works. The round stays open while any worker runs.",
                      f"- When every card above has a worker or a verdict, Read "
                      f"{Path(getattr(self, 'work_dir', '.') or '.') / CARDS_NEXT}: the next "
                      f"cards, kept current while this round runs (it changes when the delta "
                      f"sweep completes). Work them the same way, and Read it again after.",
                      "- Record each worker's conclusion in your notes file as it comes in."]
            if os.environ.get("CRC_WORKER_MODEL_PINNED", "1") == "0":
                # CRC_WORKER_MODEL_PINNED=0: workers start on the cheap model and
                # the orchestrator asks for the strong one where it is worth the cost
                deep = os.environ.get("ANTHROPIC_DEFAULT_OPUS_MODEL") or "the strong model"
                fast = os.environ.get("ANTHROPIC_DEFAULT_SONNET_MODEL") or "the fast model"
                ratio = _cost_ratio(deep, fast)
                cost = f"about {ratio}x the cost per token" if ratio else "at a higher cost"
                default = prompts.worker_model()
                parts += [f"- Workers run on `{default}` ({fast if default == 'sonnet' else default}) "
                          f"unless you ask for more. You may give a dispatch `model: \"opus\"` "
                          f"({deep}, {cost}) when the work is worth it: crafting or debugging an "
                          f"input that a first attempt did not get to the sink, settling a "
                          f"verdict a card depends on, re-checking a disputed one. Gathering "
                          f"(reading the code on a path, one reachability question, collecting "
                          f"facts) stays on `sonnet`. Spend counts against the round's budget."]
        try:
            bugs = promote.known_bugs()
        except Exception:  # noqa: BLE001 - the state file is advisory here
            bugs = []
        mapped = {h for b in bugs for h in b["stack_hashes"]}
        sites = {b["site"] for b in bugs}
        for x in self.promoted:         # promotions the shared state does not cover
            key = promote.site_key(x.get("category") or "", x.get("top_frame") or "")
            if x.get("stack_hash") not in mapped and key and key not in sites:
                sites.add(key)
                bugs.append({"site": key, "smallest": "?", "stack_hashes": []})
        if bugs:
            parts += ["", "Already submitted (by you or the fuzzer), one line per crash site. "
                          "A new crash site is worth most: spend the round on other code. For "
                          "a listed site only an input smaller than its smallest PoV is still "
                          "submitted; that is worth crafting when the format has lengths, "
                          "checksums or structure the automatic byte-level minimizer cannot "
                          "shrink."]
            for b in bugs[:20]:
                parts.append(f"- {b['site']}: smallest PoV {b['smallest']} bytes")
        return "\n".join(parts)

    def _known_stacks(self) -> set:
        """Progress so far, as a set that grows on progress: one entry per
        crash site and its smallest PoV, from the promoter's shared state (so
        the agent's crc-promote-pov submissions count). A new stack hash at a
        known site is not progress; a smaller PoV for one is. Stacks the state
        does not map to a site count by their hash."""
        known: set = set()
        mapped: set = set()
        try:
            for b in promote.known_bugs():
                known.add(f"{b['site']}#{b['smallest']}")
                mapped.update(b["stack_hashes"])
        except Exception:  # noqa: BLE001 - the state file is advisory here
            logger.debug("promote state unreadable", exc_info=True)
        known |= {s.get("stack_hash") for s in self.promoted
                  if s.get("stack_hash") and s.get("stack_hash") not in mapped}
        return known

    def _policy(self):
        name = (os.environ.get(STEP_POLICY_ENV) or "parity").strip().lower()
        if name not in stoprules.POLICIES:
            logger.warning("%s=%r is not one of %s; using parity", STEP_POLICY_ENV, name,
                           "|".join(stoprules.POLICIES))
            name = "parity"
        dry, stall = os.environ.get(DRY_ROUNDS_ENV), os.environ.get(STALL_ENV)
        floor = os.environ.get(MIN_ROUND_ENV)
        # delta: dry limit 2, not 1 -- a delta can hold several CPVs, and one dry
        # round after the first find would stop the search for the next one
        return stoprules.default_policy(
            delta=self.delta, name=name,
            dry_limit=int(dry) if dry else None, stall_s=float(stall) if stall else None,
            min_round_s=float(floor) if floor else None,
            reopen_max=REOPEN_MAX, give_up_after_s=GIVE_UP_AFTER_S, min_run_s=MIN_RUN_S)

    def _open_targets(self) -> int:
        """Delta items still open in the sweep (0 without a sweep)."""
        if self.sweep_path is None:
            return 0
        try:
            return len(cc_sweep.open_items(cc_sweep.load(self.sweep_path)))
        except Exception:  # noqa: BLE001
            return 0

    def _corpus_size(self) -> int:
        from crs.tools.common import corpus_dir
        try:
            return sum(1 for p in corpus_dir(self.harness).iterdir() if p.is_file())
        except OSError:
            return 0

    def _budget_left(self) -> bool:
        if CAP_USD <= 0 or self.budget is None:
            return False
        try:
            return self.budget.guard() > 0.5
        except Exception:  # noqa: BLE001 - BudgetError or anything else: no round
            return False

    def rounds(self, role_prompt: str, base_prompt: str) -> None:
        """Model rounds until a stop rule says otherwise; the reason is kept
        for idle()'s reopen and give-up decisions."""
        self._role, self._base = role_prompt, base_prompt
        if self.steps is None:
            self.steps = stoprules.Rounds(self._policy())
            logger.info("stop policy: %s", self.steps.policy)
        reason = self._run_rounds(role_prompt, base_prompt) or "stopped"
        self.steps.stop(reason, known=len(self._known_stacks()), corpus=self._corpus_size())

    def _run_rounds(self, role_prompt: str, base_prompt: str) -> str:
        idle_rounds = 0
        policy_refusals = 0
        if CAP_USD <= 0:
            logger.warning("no model budget (CRC_FIND_CAP_USD=%s): no model rounds; the fuzzer "
                           "and promoter work alone", CAP_USD)
            return "no model budget"
        if self.models is None:
            self.models = _Models.from_env()
            if self.models.primary:
                logger.info("round model %s, fallback %s", self.models.primary,
                            self.models.fallback or "none")
        while not self.stop.is_set():
            try:
                left = self.budget.guard()
            except errors.BudgetError as e:
                logger.warning("model budget done (%s); deterministic work continues", e)
                return f"budget: {e}"
            except Exception:  # noqa: BLE001 - the budget code must not end the run
                logger.exception("budget guard failed; model rounds stop, deterministic work continues")
                return "budget: guard failed"
            self._round_i += 1
            i = self._round_i
            if i == 1:
                self._wait_card_sweep()
            cards, batch = self._next_cards()
            self._frontier_text = self._frontier_facts(batch)
            if i == 1 and self.facts is not None:
                ok = bootfacts.wait_first(self.facts, self.stop)
                logger.info("boot facts before round 1: %s", "ready" if ok else "partial (not waiting longer)")
            log = self.work_dir / f"claude_round{i:03d}.jsonl"
            cap = max(0.5, min(ROUND_USD, left))
            model, model_args = self.models.pick()
            extra = ["--settings", str(self.settings_path), *model_args]
            limit = None
            if self.max_budget_flag and crc_budget.cli_can_price():
                extra += ["--max-budget-usd", f"{cap:.2f}"]
            else:
                limit = crc_budget.RoundLimit(cap)
            stall_s = self.steps.stall_for(open_targets=self._open_targets())
            stall = (_Stall(self._known_stacks, stall_s, progress=self._round_progress,
                            due=lambda round_s, idle_s, stall_s=stall_s: self.steps.stall_due(
                                round_s=round_s, idle_s=idle_s, stall_s=stall_s))
                     if stall_s > 0 else None)
            timeout, clock = ROUND_TIMEOUT_S, None
            if orchestrating() and WORKER_GRACE_S > 0:
                timeout, clock = ROUND_TIMEOUT_S + WORKER_GRACE_S, self._time_limit(ROUND_TIMEOUT_S)
            feed = self._card_feed(batch, log) if orchestrating() else None
            if feed is not None:
                feed()                              # the first batch after these cards
            checks = [c for c in (limit, stall, clock, feed) if c is not None]
            stop = checks[0] if len(checks) == 1 else None
            if len(checks) > 1:
                def stop(checks=checks):
                    return next((r for r in (c() for c in checks) if r), None)
            env = None
            if orchestrating() and WORKERS_BACKGROUND:
                env = {"CLAUDE_CODE_DISABLE_BACKGROUND_TASKS": None,
                       hosthooks.BACKGROUND_ENV: "1",
                       hosthooks.DISPATCH_UNTIL_ENV: f"{time.time() + ROUND_TIMEOUT_S:.0f}"}
            node = ClaudeCodeNode(cwd=self.source_dir, system_prompt=role_prompt, model=model,
                                  log_path=log, extra_args=extra, timeout=timeout,
                                  disallowed_tools=DISALLOWED_TOOLS, should_stop=stop, env=env,
                                  on_task_end=self._worker_ended if env else None)
            prompt = self._round_prompt(base_prompt, cards)
            (self.work_dir / f"round{i:03d}_prompt.txt").write_text(prompt)
            logger.info("round %d: cap %.2f USD, %d card(s), budget %s", i, cap, len(batch),
                        self.budget.status())
            if model:
                logger.info("round %d model: %s%s", i, model,
                            " (the cards of a declined round)" if self.models.retry else "")
            t0 = time.monotonic()
            started = time.time()
            known, swept = self._known_stacks(), self._sweep_done()
            result = node({"messages": [HumanMessage(content=prompt)]})
            took = time.monotonic() - t0
            meta = getattr(result["messages"][-1], "additional_kwargs", {}) or {}
            if meta.get("stopped") or meta.get("timed_out"):
                self._wrap_up(i, log, role_prompt, meta, model=model)
            self._harvest_inputs(started)
            self._harvest_worker_notes(i, started)
            self._feed_inputs(started, i)
            nudges = self._nudges_since(started)
            self._remember(i, log, meta, nudges=nudges, model=model)
            self.checkpoint()
            rows = crc_budget.record(self.c, agent="finder", scope="find",
                                     call_id=f"round{i}:{meta.get('session_id') or 'nosession'}",
                                     stream_log=log)
            logger.info("round %d done in %.0fs: turns=%s cost(cli)=%s ledger rows=%d "
                        "governor nudges=%d", i, took, meta.get("num_turns"),
                        meta.get("total_cost_usd"), len(rows), nudges)
            tail = _tail(log)
            if "unknown option" in tail and "--max-budget-usd" in tail:
                logger.warning("this Claude CLI has no --max-budget-usd; rounds rely on the guard")
                self.max_budget_flag = False
                continue
            failed = bool(meta.get("is_error"))
            refusal = crc_budget.refusal(tail) if failed else None
            if refusal is not None:
                crc_budget.note_exhausted(self.c, agent="finder", scope="find",
                                          reason=str(refusal))
                logger.warning("provider refused: %s; deterministic work continues", refusal)
                return f"budget: provider refused ({refusal})"
            declined = crc_budget.policy_refusal(tail) if failed else None
            if self.models.armed and model == self.models.primary:
                answer = getattr(result["messages"][-1], "content", "")
                why = declined or crc_budget.guardrail(
                    _tail(log, GUARDRAIL_TAIL), answer if isinstance(answer, str) else "")
                if why and self.models.declined(model):
                    # its cards stay in the queue, nothing counts as a dry
                    # round, and nothing waits: the fallback takes them now
                    logger.warning("round %d: %s declined (%s); its %d card(s) run again on "
                                   "%s now (%d of %d declined rounds before %s runs the rest)",
                                   i, model, why[:300], len(batch), self.models.fallback,
                                   self.models.refusals, self.models.max_refusals,
                                   self.models.fallback)
                    try:
                        if self.c is not None:
                            from cc_fuzzer_core import events
                            events.append(self.c.state_dir, "model_fallback", round=i, model=model,
                                          fallback=self.models.fallback, reason=why[:300],
                                          refusals=self.models.refusals)
                    except Exception:  # noqa: BLE001 - the event is advisory
                        logger.exception("could not record the model fallback")
                    continue
            self.models.ran(model)
            if declined:
                policy_refusals += 1
                if policy_refusals >= MAX_POLICY_REFUSALS:
                    logger.warning("provider declined %d rounds in a row under its usage "
                                   "policy (%s); model rounds stop, deterministic work "
                                   "continues", policy_refusals, declined)
                    return f"policy refusals: {policy_refusals}"
            else:
                policy_refusals = 0
            if (rows or crc_budget.reached_model(log)) and not (failed and took < QUICK_ERROR_S):
                # the model worked these cards; the next round takes the next ones
                worked = {c["candidate_id"] for c in _cards_worked(batch, log)}
                for c in batch:
                    cid = c["candidate_id"]
                    if cid not in worked:
                        self._card_skips[cid] = self._card_skips.get(cid, 0) + 1
                    # untouched twice: the model passed it over; it does not return again
                    if cid in worked or self._card_skips.get(cid, 0) >= CARD_SKIPS_MAX:
                        self.done.append(cid)
                if feed is not None and feed.fed:
                    took = [c["candidate_id"] for c in _cards_worked(list(feed.fed.values()), log)]
                    self.done.extend(cid for cid in took if cid not in self.done)
                    logger.info("round %d: %d of %d fed card(s) worked", i, len(took),
                                len(feed.fed))
                if len(worked) < len(batch):
                    logger.info("round %d: %d of %d card(s) untouched; they stay in the queue "
                                "(at most %d rounds)", i, len(batch) - len(worked), len(batch),
                                CARD_SKIPS_MAX)
                idle_rounds = 0
                new = self._known_stacks() - known
                progressed = bool(new) or self._sweep_done() > swept
                d = self.steps.after_round(worked=True, progressed=progressed,
                                           known_before=len(known),
                                           open_targets=self._open_targets())
                if d.action == stoprules.STOP:
                    logger.warning("%s; model rounds stop, the fuzzer and promoter continue",
                                   d.reason)
                    return f"dry: {d.reason}"
                continue
            # nothing reached a model (an upstream or network error), or it
            # ended at once with an error: keep the cards for the next round
            # and back off instead of spinning
            idle_rounds += 1
            wait = min(60 * 2 ** (idle_rounds - 1), 900)
            err = declined or next((ln.strip() for ln in reversed(tail.splitlines())
                                    if "API Error" in ln), "")
            logger.warning("round %d did no work (%d in a row)%s; retrying in %ds",
                           i, idle_rounds, f": {err[:300]}" if err else "", wait)
            self.stop.wait(wait)
        return "stopped by the run"

    def _worker_ended(self, task_id: str, event: dict) -> None:
        """A subagent end the CLI reported (background workers): after
        WORKER_END_CHECK_S, for its SubagentStop to land first, a card-worker
        the hook never saw stop ended at its turn limit and is escalated
        (hosthooks.worker_ended)."""
        def check():
            if hosthooks.worker_ended(task_id, str(event.get("output_file") or "")):
                logger.info("worker %s ended with no SubagentStop (turn limit): "
                            "waits for a deep-worker", task_id)
        t = threading.Timer(WORKER_END_CHECK_S, check)
        t.daemon = True
        t.start()

    def _workers_active(self, now: float | None = None) -> int:
        """Workers running now: started, not stopped, and for less than their
        cap (DEEP_MAX_S for a deep-worker, WORKER_MAX_S for the others). A
        stop closes its start by agent id, whatever type the stop names."""
        log = self.work_dir / WORKERS_LOG
        if not log.is_file():
            return 0
        now = time.time() if now is None else now
        open_ = {}
        try:
            for ln in log.read_text().splitlines():
                ev = json.loads(ln)
                if ev.get("event") == "start" and ev.get("agent_type"):
                    open_[ev.get("agent_id")] = (float(ev.get("ts") or 0), ev["agent_type"])
                elif ev.get("event") == "stop":
                    open_.pop(ev.get("agent_id"), None)
        except (OSError, ValueError):
            return 0
        return sum(1 for t, kind in open_.values()
                   if now - t < (DEEP_MAX_S if kind == "deep-worker" else WORKER_MAX_S))

    def _round_progress(self) -> int:
        """What resets the round's stall clock besides a new stack: delta sweep
        verdicts, and each stall check while a worker is working."""
        done = self._sweep_done()
        if self._workers_active():
            self._worker_ticks = getattr(self, "_worker_ticks", 0) + 1
        return done + getattr(self, "_worker_ticks", 0)

    def _time_limit(self, limit_s: float):
        """`should_stop` for the round's time limit while orchestrating: past
        `limit_s`, a reason once no worker is running. The CLI's own timeout
        (limit_s + WORKER_GRACE_S) ends the round after that."""
        t0 = time.monotonic()

        def due():
            if time.monotonic() - t0 < limit_s or self._workers_active():
                return None
            return "time limit"
        return due

    def _harvest_worker_notes(self, i: int, since: float) -> int:
        """The tail of each worker notes file written since `since` (time.time()),
        appended to notes.md under this round. Returns how many."""
        d = self.work_dir / WORKER_NOTES
        try:
            files = sorted((p for p in d.glob("*.md") if p.is_file() and p.stat().st_mtime >= since),
                           key=lambda p: p.stat().st_mtime)
        except OSError:
            return 0
        if not files:
            return 0
        parts = [f"\n## Round {i}: worker notes ({len(files)})"]
        for p in files:
            text = p.read_text(errors="replace").strip()
            if len(text) > WORKER_NOTES_TAIL:
                text = "..." + text[-WORKER_NOTES_TAIL:]
            parts.append(f"### {WORKER_NOTES}/{p.name}\n{text}")
        try:
            with open(self.work_dir / self.NOTES, "a") as f:
                f.write("\n".join(parts) + "\n")
        except OSError:
            return 0
        logger.info("round %d: %d worker notes file(s) added to the notes", i, len(files))
        return len(files)

    def _harvest_inputs(self, since: float) -> int:
        """Inputs the round wrote in its work dir but did not hand over: a
        round stopped at its budget cap loses them otherwise (e.g.
        confirmed-crashing PoVs left in {work_dir}/povs, never copied to the
        candidates dir). They go to the candidates dir for normal triage;
        only crashing ones are promoted."""
        skip = {paths.POV_CANDIDATES.resolve(), (self.work_dir / CULL_SCAN_DIR).resolve(),
                (self.work_dir / "cull").resolve(), (self.work_dir / "fuzz").resolve()}
        found = []
        for p in self.work_dir.rglob("*"):
            try:
                if (not p.is_file() or p.is_symlink() or p.name.startswith(".")
                        or p.suffix.lower() in _NOT_INPUT
                        or any(w in part.lower() for part in p.relative_to(self.work_dir).parts[:-1]
                               for w in ("seed", "corpus"))
                        # our own audit bundles (state copies, minimized PoVs)
                        or any(part.lstrip(".").startswith("crc-report")
                               for part in p.relative_to(self.work_dir).parts[:-1])
                        or any(s in p.resolve().parents for s in skip)
                        or p.parent == self.work_dir):       # round logs, prompts
                    continue
                st = p.stat()
            except OSError:
                continue
            if st.st_mtime >= since and 0 < st.st_size <= HARVEST_MAX_BYTES:
                found.append((st.st_mtime, p))
        found = [p for _, p in sorted(found, reverse=True)[:HARVEST_MAX]]
        # one quick run each: a full triage of a non-crashing input costs ~45 s
        # on a large target, and the agent's fuzzer seeds never crash
        found = [p for p in found if _crashes_once(p, self.harness)]
        paths.POV_CANDIDATES.mkdir(parents=True, exist_ok=True)
        for p in found:
            rel = p.relative_to(self.work_dir).as_posix().replace("/", "_")
            shutil.copyfile(p, paths.POV_CANDIDATES / f"agent-wip-{rel}")
        if found:
            logger.info("round left %d input(s) in %s; queued for triage", len(found),
                        self.work_dir)
        return len(found)

    def _round_inputs(self, since: float) -> list:
        """Files the round wrote under the work dir that look like inputs, its
        seed directories included, newest first."""
        skip = {paths.POV_CANDIDATES.resolve(), (self.work_dir / CULL_SCAN_DIR).resolve(),
                (self.work_dir / "cull").resolve(), (self.work_dir / "fuzz").resolve()}
        found = []
        for p in self.work_dir.rglob("*"):
            try:
                rel = p.relative_to(self.work_dir).parts
                if (not p.is_file() or p.is_symlink() or p.name.startswith(".")
                        or p.suffix.lower() in _NOT_INPUT or p.parent == self.work_dir
                        or any(part.startswith(".") or part.lstrip(".").startswith("crc-report")
                               for part in rel[:-1])
                        or any(s in p.resolve().parents for s in skip)):
                    continue
                st = p.stat()
            except OSError:
                continue
            if st.st_mtime >= since and 0 < st.st_size <= HARVEST_MAX_BYTES:
                found.append((st.st_mtime, p))
        return [p for _, p in sorted(found, reverse=True)[:FEED_MAX]]

    def _feed_inputs(self, since: float, i: int) -> int:
        """Coverage-merge the round's inputs into the running fuzzer's corpus,
        in the background (only the coverage-increasing ones are kept). Returns
        how many were offered."""
        if os.environ.get("CRC_FEED_INPUTS", "1") == "0":
            return 0
        files = self._round_inputs(since)
        if not files:
            return 0
        feed = self.work_dir / f".feed-{i:03d}"
        try:
            feed.mkdir(parents=True, exist_ok=True)
            for n, p in enumerate(files):
                shutil.copyfile(p, feed / f"{n:04d}-{p.name}")
        except OSError:
            logger.debug("round inputs not copied for the fuzzer", exc_info=True)
            return 0

        def merge():
            from crs.tools import fuzzer
            try:
                from crs.tools.common import corpus_dir
                before = sum(1 for _ in corpus_dir(self.harness).iterdir())
                after = fuzzer.add_seeds(self.harness, feed)
                logger.info("round %d: %d input(s) the model wrote offered to the fuzzer, "
                            "%d added to the corpus", i, len(files), after - before)
            except BaseException as e:  # noqa: BLE001 - seeds are a bonus
                logger.warning("round %d inputs not merged into the corpus: %s", i, e)
            finally:
                shutil.rmtree(feed, ignore_errors=True)
        threading.Thread(target=merge, name=f"feed-{i}", daemon=True).start()
        return len(files)

    def idle(self) -> None:
        """No model rounds running: the fuzzer and the promoter keep working.
        Every 30 s the stop policy may reopen the model rounds (evidence policy,
        new evidence) or end the run (CRC_GIVE_UP_AFTER_S)."""
        if self.steps is None:
            self.steps = stoprules.Rounds(self._policy())
            self.steps.stop("no model rounds ran")
        while not self.stop.is_set():
            self.stop.wait(30)
            self.checkpoint(bundle_every_s=600)
            now = time.monotonic()
            try:
                d = self.steps.after_stop(now_s=now, run_s=now - self._t_boot,
                                          known=len(self._known_stacks()),
                                          corpus=self._corpus_size(),
                                          budget_left=self._budget_left())
            except Exception:  # noqa: BLE001 - the policy never ends the run by accident
                logger.exception("stop policy failed; idling on")
                continue
            if d.action == stoprules.REOPEN and self._role:
                logger.info("%s", d.reason)
                self.rounds(self._role, self._base)
            elif d.action == stoprules.EXIT:
                logger.warning("giving up: %s; flushing submissions and ending the run", d.reason)
                return

    def _wrap_up(self, i: int, log: Path, role_prompt: str, meta: dict, *,
                 model: str | None = None) -> None:
        """The round was killed before it could write its notes: resume its
        session for one short turn that writes them (CRC_WRAPUP_*). Never fails
        the round."""
        try:
            sid = meta.get("session_id") or _session_of(log)
            if WRAPUP_S <= 0 or not sid or self.stop.is_set():
                return
            try:
                left = self.budget.guard()
            except errors.BudgetError:
                return
            cap = min(WRAPUP_USD, left)
            if cap < 0.05:
                return
            notes = self.work_dir / self.NOTES
            before = notes.stat().st_size if notes.is_file() else 0
            settings = gatehook.write_settings(self.work_dir / "crc-settings-wrapup.json")
            extra = ["--settings", str(settings), "--resume", sid, "--max-turns", str(WRAPUP_TURNS),
                     "--permission-mode", "default", "--tools", ""]
            limit = None
            if self.max_budget_flag and crc_budget.cli_can_price():
                extra += ["--max-budget-usd", f"{cap:.2f}"]
            else:
                limit = crc_budget.RoundLimit(cap)
            wlog = self.work_dir / f"claude_round{i:03d}_wrapup.jsonl"
            why = meta.get("stopped") or "time limit"
            sweep = (" For delta sweep items you have evidence for, give the item id and its "
                     "verdict (crash/reached/unreachable/safe) with the evidence."
                     if self.sweep_path is not None else "")
            prompt = ("This round has been stopped (" + why + ") and will not continue; you "
                      "have no tools now. Reply with notes for the next round, as plain text, "
                      "one line each: every conclusion with its file:line, what you ruled out "
                      "and why, each input you built (its path) and what it showed, and the "
                      "exact step you were about to take next." + sweep + " Only the notes.")
            t0 = time.monotonic()
            node = ClaudeCodeNode(cwd=self.source_dir, system_prompt=role_prompt, log_path=wlog,
                                  model=model, extra_args=extra, timeout=WRAPUP_S,
                                  skip_permissions=False,
                                  should_stop=limit)
            out = node({"messages": [HumanMessage(content=prompt)]})
            wmeta = getattr(out["messages"][-1], "additional_kwargs", {}) or {}
            text = (getattr(out["messages"][-1], "content", "") or "").strip()
            if text and not wmeta.get("is_error"):
                with open(notes, "a") as f:
                    f.write(f"\n## Round {i} (stopped: {why})\n{text[:6000]}\n")
            crc_budget.record(self.c, agent="finder", scope="find",
                              call_id=f"round{i}:wrapup:{sid}", stream_log=wlog)
            added = (notes.stat().st_size if notes.is_file() else 0) - before
            logger.info("round %d wrap-up (%s) in %.0fs: notes +%d bytes, turns=%s", i, why,
                        time.monotonic() - t0, added, wmeta.get("num_turns"))
            if self.c is not None:
                from cc_fuzzer_core import events
                events.append(self.c.state_dir, "round_wrapup", round=i, notes_added=added,
                              took=round(time.monotonic() - t0), error=bool(wmeta.get("is_error")))
        except Exception:  # noqa: BLE001 - the notes are a convenience
            logger.warning("round %d wrap-up failed", i, exc_info=True)

    def _nudges_since(self, since: float) -> int:
        """Governor nudges logged since `since` (time.time())."""
        try:
            lines = Path(os.environ.get(hosthooks.GOVERNOR_LOG_ENV) or "").read_text().splitlines()
        except OSError:
            return 0
        n = 0
        for ln in lines:
            try:
                n += json.loads(ln).get("ts", 0) >= since
            except (ValueError, AttributeError):
                continue
        return n

    def _remember(self, i: int, log: Path, meta: dict, *, nudges: int = 0,
                  model: str | None = None) -> None:
        """The round's digest: kept for the next prompts and logged as an event."""
        try:
            d = rounddigest.digest(log, round_no=i)
            self.digests.append(d)
            if self.c is not None:
                from cc_fuzzer_core import events
                events.append(self.c.state_dir, "model_round", round=i, files_read=d["files_read"],
                              runs=d["runs"], crashes=d["crashes"], wrote=len(d["wrote"]),
                              turns=meta.get("num_turns"), cost_cli=meta.get("total_cost_usd"),
                              governor_nudges=nudges, model=model)
        except Exception:  # noqa: BLE001 - memory is advisory
            logger.exception("round digest failed")

    def _coverage(self) -> None:
        """A coverage snapshot (background thread): never raises."""
        try:
            from crs.tools import coverage
            from crs.tools.common import corpus_dir
            out = coverage.function_counts(self.harness, corpus_dir(self.harness),
                                           out_dir=paths.crc_dir() / "coverage")
            logger.info("coverage snapshot: %s", out or "none (no coverage build, corpus or tools)")
            self._fuzzer_health()
            if out and self.facts is not None:
                self.facts.note_reach(self._coverage_json())
        except Exception:  # noqa: BLE001 - evidence must not stop the run
            logger.exception("coverage snapshot failed")

    def _fuzzer_health(self) -> None:
        """Log the fuzzer's coverage; WARNING when it has none after
        FUZZER_DEAD_S, so a fuzzer that never covers anything is noticed."""
        from crs.tools import fuzzer
        h = fuzzer.health(self.harness)
        if not h:
            return
        if not h["cov"] and h["seconds"] >= FUZZER_DEAD_S:
            logger.warning("fuzzer has no coverage after %ss (%s 'fuzz target exited' in its log "
                           "tail): it is not fuzzing", h["seconds"], h["target_exited"])
        else:
            logger.info("fuzzer: cov %s, corpus %s after %ss", h["cov"], h["corpus"], h["seconds"])

    def checkpoint(self, *, bundle_every_s: float = 0) -> None:
        """Refresh crc-report-latest, and start a coverage snapshot when one is
        due. Never raises: evidence must not stop the run."""
        now = time.monotonic()
        try:
            busy = self._coverage_thread is not None and self._coverage_thread.is_alive()
            if COVERAGE_EVERY_S > 0 and not busy and now - self._coverage_at >= COVERAGE_EVERY_S:
                self._coverage_at = now
                self._coverage_thread = threading.Thread(target=self._coverage,
                                                         name="crc-coverage", daemon=True)
                self._coverage_thread.start()
            if now - getattr(self, "_bundle_at", 0.0) >= bundle_every_s:
                self._bundle_at = now
                self._bundle(name="crc-report-latest")
        except Exception:  # noqa: BLE001
            logger.exception("checkpoint failed")

    def finish(self) -> Path | None:
        self.stop.set()
        return self._bundle()

    def _bundle(self, name: str | None = None) -> Path | None:
        try:
            return report.bundle(self.work_dir, name=name, extra={
                "harness": self.harness, "delta": self.delta,
                "budget": self.budget.status() if self.budget else None,
                "promoted": self.promoted, "done_candidates": self.done,
                "cull": cullflow.summary(cullflow.latest_intake(self.c)) if self.c else None},
                files=cullflow.build_outputs() + cullflow.build_outputs(
                    self.work_dir / CULL_SCAN_DIR))
        except Exception:  # noqa: BLE001 - the report never blocks submission
            logger.exception("audit bundle failed")
            return None


def _crashes_once(p: Path, harness: str) -> bool:
    """One run on the fuzzing build, as run-pov would; unknown counts as a crash
    (triage decides)."""
    from cc_fuzzer_crc import libcrs, localrun
    try:
        outcome, _ = libcrs.pov_outcome(localrun.run(str(p), harness))
    except Exception:  # noqa: BLE001 - when in doubt, let triage look
        return True
    return outcome != libcrs.NO_CRASH


def _tail(path: Path, n: int = 16000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-n:].decode("utf-8", "replace")

"""cull in the finder: check, rerank, intake, queue, cards, feedback, hints.

The build phase scans the whole project once (no diff there). Everything
after that works on its SARIF, with no CodeQL:

    full.sarif ──> rerank(--diff, --feedback) ──> ranked-N.sarif
                                                      │ cull's contract check
                  cc-fuzzer intake ◄──────────────────┘
                  ├─ queue.order(delta=)   reached tiers first, nearest the diff first
                  ├─ cards                 prompt blocks for the next round
                  ├─ hints.merge           input hints (exact bytes) -> -dict
                  └─ feedback.jsonl  ◄──── every triage; fed back to the next rerank

`cull rerank --diff` gives delta mode's bands (in-diff, changed-function,
near-change, changed-file) in seconds; only `diff-flow` needs the database,
and is the one band this route does not have. `--feedback` drops the
candidates triage already confirmed and sinks the refuted ones.
`candidate_id` never changes, so feedback rows keep matching.
"""
from __future__ import annotations

import hashlib
import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import Iterable, Mapping

from cc_fuzzer_crc import paths

logger = logging.getLogger("cc_fuzzer_crc.cullflow")

RERANK_TIMEOUT_S = 300


def _features(cfg: Mapping):
    from cc_fuzzer_core import features
    return features.load(dict(cfg))


def latest_intake(c) -> dict | None:
    from cc_fuzzer_core.integrations.cull import intake
    try:
        return intake.latest(c.state_dir)
    except (OSError, ValueError):
        return None


def check(sarif) -> list[str]:
    """cull's own contract check (`cull.check.check`): [] when valid. A
    missing cull is not a problem with the file; it returns []."""
    try:
        from cull import check as cull_check
    except ImportError:
        return []
    try:
        doc = json.loads(Path(sarif).read_text())
    except (OSError, ValueError) as e:
        return [f"unreadable: {e}"]
    return [str(p) for p in cull_check.check(doc)]


def run_intake(c, sarif, *, config: Mapping, diff=None) -> dict | None:
    """Check, validate and normalize cull's SARIF into the campaign. None when
    the feature is off or the SARIF is unusable (the finder runs without cull)."""
    from cc_fuzzer_core.integrations.cull import intake
    if not _features(config).enabled("cull_intake"):
        return None
    problems = check(sarif)
    if problems:
        logger.warning("cull check: %s breaks the contract (%d problem(s)): %s", sarif,
                       len(problems), "; ".join(problems[:5]))
        return None
    try:
        doc = intake.intake(str(sarif), config=config, diff=str(diff) if diff else None)
    except (intake.IntakeError, OSError, ValueError) as e:
        logger.warning("cull intake of %s failed: %s", sarif, e)
        return None
    raw = (doc.get("provenance") or {}).get("raw") or {}
    if raw.get("escalate"):
        # escalation spends model tokens and breaks byte-identical reruns
        logger.warning("cull ran with --escalate %s; its ranking is not reproducible",
                       raw.get("escalate"))
    if doc.get("degraded_fields"):
        logger.warning("cull intake derived fields locally (older cull?): %s",
                       ", ".join(doc["degraded_fields"]))
    written = intake.write(doc, c.state_dir, config=config)
    logger.info("cull intake: %s candidate(s), reach %s, confidence %s -> %s",
                doc["counts"]["candidates"], doc["counts"]["by_reach_tier"],
                doc["counts"]["by_confidence"], written["intake"])
    return doc


def feedback_path(c) -> Path:
    from cc_fuzzer_core.integrations.cull import feedback
    return feedback.path(c.state_dir)


def rerank(sarif, out: Path, *, diff=None, feedback=None) -> Path | None:
    """`cull rerank SARIF [--diff D] [--feedback F] -o OUT`. None when there
    is nothing to apply, cull is missing, or the rerank fails; the caller
    keeps the SARIF it had."""
    fb = Path(feedback) if feedback else None
    if fb is not None and (not fb.is_file() or fb.stat().st_size == 0):
        fb = None
    if not diff and fb is None:
        return None
    exe = shutil.which("cull")
    if not exe:
        logger.info("cull rerank skipped: no cull on PATH")
        return None
    out.parent.mkdir(parents=True, exist_ok=True)
    cmd = [exe, "rerank", str(sarif), "-o", str(out)]
    if diff:
        cmd += ["--diff", str(diff)]
    if fb is not None:
        cmd += ["--feedback", str(fb)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=RERANK_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.warning("cull rerank failed: %s", e)
        return None
    if p.returncode != 0 or not out.is_file() or out.stat().st_size == 0:
        logger.warning("cull rerank exited %s: %s", p.returncode,
                       " | ".join((p.stderr or "").strip().splitlines()[-3:]))
        return None
    return out


class Ranking:
    """The finder's current cull ranking: the build-phase SARIF, re-ranked
    against the diff at boot and against triage feedback between rounds."""

    def __init__(self, c, config: Mapping, *, base: Path, work: Path, diff=None):
        self.c, self.config, self.base, self.work = c, config, Path(base), Path(work)
        self.diff = diff
        self.n = 0
        self._fb_sha = ""

    def _fb_digest(self) -> str:
        p = feedback_path(self.c)
        try:
            return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else ""
        except OSError:
            return ""

    def refresh(self, *, with_feedback: bool = True) -> dict | None:
        """Re-rank (diff, and feedback when it changed) and take it in. The
        first call always produces an intake, from the base SARIF when there
        is nothing to re-rank or the rerank fails."""
        fb_sha = self._fb_digest() if with_feedback else ""
        if self.n and fb_sha == self._fb_sha:
            return None
        self.n += 1
        ranked = rerank(self.base, self.work / f"ranked-{self.n:03d}.sarif", diff=self.diff,
                        feedback=feedback_path(self.c) if fb_sha else None)
        doc = run_intake(self.c, ranked or self.base, config=self.config,
                         diff=None if ranked and self.diff else self.diff)
        if doc is None and ranked is not None:
            doc = run_intake(self.c, self.base, config=self.config, diff=self.diff)
        self._fb_sha = fb_sha
        return doc


def ordered(candidates: Iterable[Mapping], *, config: Mapping, done: Iterable[str] = (),
            budget_remaining: float | None = None, delta: bool = False,
            sweep_done: bool = False, triage: Mapping | None = None) -> dict:
    """cc-fuzzer's queue: reached tiers first; in delta mode nearest the diff
    first within each tier, and none-found candidates in or next to the
    change admitted. `triage`: the card sweep's scores (cardsweep.load)."""
    from cc_fuzzer_core.integrations.cull import queue
    return queue.order(list(candidates), done=done, budget_remaining=budget_remaining,
                       config=config, delta=delta, sweep_done=sweep_done, triage=triage or None)


def cards(candidates: Iterable[Mapping], *, config: Mapping, top_k: int | None = None,
          source_root=None, pool=None) -> dict:
    from cc_fuzzer_core.integrations.cull import cards as _cards
    return _cards.render(list(candidates), config=config, top_k=top_k, source_root=source_root,
                         pool=pool)


def feedback_from_triage(c, export: Mapping) -> dict | None:
    from cc_fuzzer_core.integrations.cull import feedback
    from cc_fuzzer_core import config as core_config
    if not _features(core_config.load(c)).enabled("cull_feedback"):
        return None
    doc = latest_intake(c)
    if not doc:
        return None
    return feedback.from_triage(c.state_dir, doc, export)


def hints(c, dict_path) -> dict | None:
    """Merge the intake's input hints (their exact bytes) into a dictionary."""
    from cc_fuzzer_core.integrations.cull import hints as _hints
    doc = latest_intake(c)
    if not doc:
        return None
    return _hints.merge(doc.get("candidates") or [], dict_path)


def find_sarif(root: Path | None = None) -> Path | None:
    """The build phase's cull output: full.sarif, if the scan produced one."""
    root = Path(root or paths.CULL_OUT)
    p = root / "full.sarif"
    return p if p.is_file() and p.stat().st_size > 0 else None


def build_outputs(root: Path | None = None) -> list[Path]:
    """The build phase's cull files worth keeping in the audit bundle."""
    root = Path(root or paths.CULL_OUT)
    return [p for p in (root / n for n in ("full.sarif", "dropped.jsonl", "status.json",
                                           "check.txt", "scan.log")) if p.is_file()]


def summary(doc: Mapping | None) -> dict:
    if not doc:
        return {}
    return {"candidates": (doc.get("counts") or {}).get("candidates"),
            "provenance": {k: (doc.get("provenance") or {}).get(k)
                           for k in ("cull_version", "db_sha256", "diff_sha256", "pack_sha256",
                                     "evidence_version", "degraded")},
            "degraded_fields": doc.get("degraded_fields")}

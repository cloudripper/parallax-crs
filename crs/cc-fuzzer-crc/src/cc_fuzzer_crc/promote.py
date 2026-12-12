"""Triage a PoV candidate and, if it is true and worth submitting, promote it.

The only code that writes /artifacts/povs. Agents and the fuzzer write
candidates to paths.POV_CANDIDATES; the runner's watcher thread and the
`crc-promote-pov` CLI (which an agent may call for a verdict) both come
here, serialized by one file lock so `max_variants_per_stack_hash` holds
across processes.

    candidate -> quick replay (cheap stack hash and cause; skip a bug already at
                 its cap, and an input that is an exit, a leak, a timeout or an OOM)
              -> crs.triage (replay x3, minimize, oracle = libCRS run-pov, policy)
              -> r.should_submit ? write r.pov (minimized) into /artifacts/povs
              -> triage-export/v1 kept under state/crc/triage/, cull feedback

A crash that does not replay on the debug build (-O0 changes layout) is
triaged again on the fuzzing build before it is given up.

libFuzzer saves a harness that called exit() and a leak report as crash-*
too (a 3 h sqlite3 run queues hundreds), and the policy rejects every one
of them after a full triage on both builds. The quick replay's cause
(cc-fuzzer's classify.cause) turns them away after one run, and triage runs
with screen=SCREEN so a non-crash costs one run per build, not three.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import logging
import os
import shutil
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Callable, Mapping

from cc_fuzzer_core import crs

from cc_fuzzer_crc import basecheck, devnull, libcrs, paths, policy, scoring

logger = logging.getLogger("cc_fuzzer_crc.promote")

STATE_FILE = "promote-state.json"
# a stack hash triaged this many times without a submission is not re-triaged
MAX_ATTEMPTS_PER_STACK = 3
# Submissions per crash site (category + top frame). A stack hash includes the
# callers, so one bug reached through many callers looks like many bugs: on
# AIxCC's mosquitto delta every config keyword reaching config__add_listener
# (conf.c:166) hashes differently, and one line can become 23 PoVs. After the first
# PoV at a site another is submitted only when it is smaller than all before it
# (the target is the smallest input that triggers the bug), at most SITE_MAX.
# CRC scoring: a duplicate of an accurate PoV is free, but every PoV at a site
# that matches no CPV is one more inaccurate submission, so keep this low.
SITE_MAX = int(os.environ.get("CRC_SITE_MAX", "2"))
# The causes worth a full triage. The policy (memory-safety, plus UBSan in an
# `undefined` sanitizer build, both cause "crash") rejects the others whatever
# triage says.
SCREEN = ("crash",)
# quick-replay causes turned away without a triage, and the status reported.
# A timeout or an OOM is triaged when scoring.wanted() says this run can
# submit it (the scorer counts both on most harnesses), at most
# HEAVY_TRIAGES of them a run: each costs several 25 s replays.
NOT_TRIAGED = {"exit": crs.NOT_A_CRASH, "leak": crs.REJECTED,
               "timeout": crs.REJECTED, "oom": crs.REJECTED}
HEAVY_TRIAGES = int(os.environ.get("CRC_HANG_OOM_TRIAGES", "8"))
# Hangs and OOMs skip the delta-relevance test (see policy), so a slow target could
# otherwise submit a run's worth of them: cap how many ever go out.
HEAVY_SUBMITS = int(os.environ.get("CRC_HANG_OOM_SUBMITS", "2"))


def site_key(category: str, top_frame: str) -> str:
    return f"{category or 'crash'} at {top_frame}" if top_frame else ""


@contextlib.contextmanager
def _locked():
    lock = paths.crc_dir() / "promote.lock"
    with open(lock, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _load_state() -> dict:
    p = paths.crc_dir() / STATE_FILE
    try:
        doc = json.loads(p.read_text())
    except (OSError, ValueError):
        doc = {}
    doc.setdefault("seen", {})          # stack_hash -> submitted count
    doc.setdefault("attempts", {})      # stack_hash -> triage count
    doc.setdefault("processed", {})     # original sha256 -> summary
    doc.setdefault("sites", {})         # stack_hash -> top frame (where the bug is)
    doc.setdefault("rejections", {})    # stack_hash -> why its last triage did not submit
    doc.setdefault("site_best", {})     # site -> smallest PoV submitted there (bytes)
    doc.setdefault("site_count", {})    # site -> PoVs submitted there
    doc.setdefault("stack_site", {})    # stack_hash -> site
    doc.setdefault("delta_miss", {})    # site -> confirmed crash withheld only for relevance
    doc.setdefault("heavy", 0)          # timeouts/OOMs sent to triage (HEAVY_TRIAGES)
    doc.setdefault("heavy_submits", 0)  # timeouts/OOMs submitted (HEAVY_SUBMITS)
    return doc


def _save_state(doc: dict) -> None:
    p = paths.crc_dir() / STATE_FILE
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=1, sort_keys=True))
    os.replace(tmp, p)


def record_for(harness: str) -> dict:
    # replay with the scorer's libFuzzer flags: a hang is then reported by
    # libFuzzer with its stack, as the scorer will see it, not killed silently
    rec = {"harness_binary": str(paths.OUT / harness), "replay_args": list(scoring.SCORER_ARGS)}
    debug = paths.DEBUG_BUILD / harness
    if debug.is_file() and os.access(debug, os.X_OK):
        rec["debug_binary"] = str(debug)
    return rec


def _without_debug(config: Mapping) -> dict:
    cfg = json.loads(json.dumps(config))
    (cfg.get("build") or {}).pop("verify_variant_source", None)
    return cfg


def _quick(record: Mapping, pov: str, harness: str, config: Mapping) -> tuple[str, str]:
    """One replay for (stack hash, cause), so a bug already at its cap, or an
    input that is not a crash worth scoring, costs one run instead of a
    minimization. ("", "") when it cannot run: the full triage decides."""
    from cc_fuzzer_core import variants
    from cc_fuzzer_core.crash import replay
    try:
        rec = variants.with_verify_source(record, config)
        r = replay.replay(rec, pov, harness=harness, attempts=1)
        return r.stack_hash or "", r.cause or ""
    except Exception:  # noqa: BLE001 - the full triage decides
        return "", ""


def _publish(src: str, harness: str, stack_hash: str, n: int) -> Path:
    """Atomic write into the watched directory: a watcher never sees a partial file."""
    paths.POV_OUT.mkdir(parents=True, exist_ok=True)
    tmp_dir = paths.POV_OUT.parent / ".crc-promote-tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    name = f"{harness}-{stack_hash or 'nohash'}-{n}.bin"
    tmp = tmp_dir / name
    shutil.copyfile(src, tmp)
    dest = paths.POV_OUT / name
    os.replace(tmp, dest)
    return dest


class Promoter:
    """One per finder container. `intake()` returns the latest cull intake
    (or None); `on_result(summary, export)` is called after every triage."""

    def __init__(self, *, harness: str, config: Mapping, campaign, delta_diff=None,
                 intake: Callable[[], Mapping | None] | None = None,
                 on_result: Callable[[dict, dict], None] | None = None,
                 do_sensitivity: bool = False):
        self.harness = harness
        self.config = dict(config)
        self.campaign = campaign
        self.delta_diff = str(delta_diff) if delta_diff else None
        self.intake = intake or (lambda: None)
        self.on_result = on_result
        self.do_sensitivity = do_sensitivity

    def _matcher(self):
        doc = self.intake()
        if not doc:
            return None
        from cc_fuzzer_core.integrations.cull import feedback
        return feedback.matcher(doc)

    def screen(self) -> tuple:
        """The causes worth a full triage in this run."""
        return SCREEN + tuple(c for c, kind in scoring.CATEGORY.items()
                              if scoring.wanted(kind, delta=bool(self.delta_diff)))

    def _triage(self, record, pov, config, seen):
        return crs.triage(record, pov, harness=self.harness, config=config,
                          campaign=self.campaign, seen=seen, delta_range=self.delta_diff,
                          candidate_matcher=self._matcher(),
                          do_sensitivity=self.do_sensitivity, screen=self.screen())

    def _base_check(self, r):
        """Delta: a confirmed crash rejected only because no frame is in the
        diff is replayed on the pre-delta build. Not crashing there means the
        delta caused it (the bug surfaced away from the changed code), so it
        is accepted; crashing there confirms it is pre-existing."""
        pv = r.policy_verdict or {}
        if not (self.delta_diff and basecheck.ENABLED and r.status == crs.CONFIRMED
                and r.submittable and pv.get("verdict") == crs.REJECT
                and pv.get("reason") == policy.DELTA_MISS and r.pov):
            return r
        v, why = basecheck.verdict(r.pov, self.harness, category=r.category,
                                   top_frame=r.top_frame)
        logger.info("pre-delta check of %s: %s (%s)", Path(r.pov).name, v, why)
        if v == basecheck.INTRODUCED:
            return replace(r, policy_verdict={**pv, "verdict": crs.ACCEPT,
                                              "reason": f"delta: {why}"})
        return replace(r, policy_verdict={**pv, "reason": f"{pv['reason']}; {why}"})

    def process(self, candidate) -> dict:
        candidate = Path(candidate)
        if not candidate.is_file() or candidate.stat().st_size == 0:
            return {"candidate": str(candidate), "status": "skipped", "reason": "empty or missing"}
        sha = libcrs.sha256_file(candidate)
        with _locked():
            state = _load_state()
            if sha in state["processed"]:
                return {**state["processed"][sha], "cached": True}
            work = paths.crc_dir() / "candidates"
            work.mkdir(parents=True, exist_ok=True)
            copy = work / f"{sha[:16]}{candidate.suffix}"
            shutil.copyfile(candidate, copy)
            record = record_for(self.harness)
            config = self.config if "debug_binary" in record else _without_debug(self.config)
            cap = int((config.get("submission") or {}).get("max_variants_per_stack_hash") or 0)

            h, cause = _quick(record, str(copy), self.harness, config)
            heavy = cause in scoring.CATEGORY and cause in self.screen()
            if heavy and state["heavy"] >= HEAVY_TRIAGES:
                heavy = False                 # over the cap: screened out, not triaged
            if heavy:
                state["heavy"] += 1
            if cause in NOT_TRIAGED and not heavy:
                summary = {"candidate": str(candidate), "sha256": sha, "stack_hash": h,
                           "status": NOT_TRIAGED[cause], "cause": cause, "should_submit": False,
                           "reason": f"screened: the input is {'an' if cause[0] in 'aeiou' else 'a'} "
                                     f"{cause}, not a crash worth scoring (one run, no triage)"}
                state["processed"][sha] = summary
                _save_state(state)
                logger.info("screened %s: %s", candidate.name, cause)
                return summary
            seen, tries = state["seen"].get(h, 0), state["attempts"].get(h, 0)
            key = state["stack_site"].get(h, "") if h else ""
            best = state["site_best"].get(key)
            raw = copy.stat().st_size
            # minimizing never grows an input, so one already smaller than the
            # site's best is worth a triage even past the stack's cap
            smaller = bool(seen) and best is not None and raw < best \
                and state["site_count"].get(key, 0) < SITE_MAX
            if h and not smaller and ((cap and seen >= cap) or tries >= MAX_ATTEMPTS_PER_STACK):
                site = state["sites"].get(h, "")
                where = f"stack {h}{f' ({site})' if site else ''}"
                if seen:
                    why = (f"{where} already submitted {seen}x, smallest PoV at that site "
                           f"{best if best is not None else '?'} bytes; this input is {raw}: "
                           f"only a smaller input for this bug is still submitted")
                else:
                    # never submitted: say why, so a policy miss is not read as "done"
                    last = state.get("rejections", {}).get(h, "")
                    why = (f"{where} triaged {tries}x and never qualified"
                           f"{f' ({last})' if last else ''}: not submitted, not retried")
                summary = {"candidate": str(candidate), "sha256": sha, "stack_hash": h,
                           "status": "skipped", "should_submit": False, "top_frame": site,
                           "reason": why}
                state["processed"][sha] = summary
                _save_state(state)
                return summary

            devnull.restore()   # the harness may have deleted it since
            t0 = time.monotonic()
            seen_for = dict(state["seen"])
            if smaller:
                seen_for[h] = 0     # the site rule below decides instead of the stack cap
            if cause == "none" and "debug_binary" in record:
                # the quick replay was the debug build's screen: go straight to the
                # fuzzing build, whose layout may show what -O0 hides
                r = crs.TriageResult(crs.NOT_A_CRASH, "did not crash on the debug build")
            else:
                r = self._triage(record, str(copy), config, seen_for)
            if r.status in (crs.NOT_A_CRASH, crs.FLAKY) and "debug_binary" in record:
                # -O0 debug layout can hide a crash the fuzzing build shows
                logger.info("%s on the debug build (%s); retrying on the fuzzing build",
                            r.status, r.reason)
                r = self._triage({"harness_binary": record["harness_binary"]}, str(copy),
                                 _without_debug(config), seen_for)
            r = self._base_check(r)
            export = r.as_dict()
            out = paths.crc_dir() / "triage" / f"{sha[:16]}.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(export, indent=1, sort_keys=True, default=str))

            summary = {"candidate": str(candidate), "sha256": sha, "stack_hash": r.stack_hash,
                       "status": r.status, "category": r.category, "top_frame": r.top_frame,
                       "cause": r.cause,
                       "should_submit": bool(r.should_submit),
                       "policy": (r.policy_verdict or {}).get("reason", ""),
                       "reason": r.reason, "export": str(out),
                       "source_candidate_id": export.get("source_candidate_id") or "",
                       "seconds": round(time.monotonic() - t0, 1)}
            if r.stack_hash:
                state["attempts"][r.stack_hash] = state["attempts"].get(r.stack_hash, 0) + 1
                if r.top_frame:
                    state["sites"].setdefault(r.stack_hash, r.top_frame)
            key = site_key(r.category, r.top_frame)
            size = int(export.get("size") or 0)
            if not size and r.pov and Path(r.pov).is_file():
                size = Path(r.pov).stat().st_size
            best = state["site_best"].get(key) if key else None
            n_site = state["site_count"].get(key, 0) if key else 0
            heavy_class = scoring.CATEGORY.get(r.category or "")
            if r.should_submit and heavy_class and state["heavy_submits"] >= HEAVY_SUBMITS:
                summary["should_submit"] = False
                summary["policy"] = (f"{HEAVY_SUBMITS} {heavy_class}(s) already submitted this "
                                     f"run (CRC_HANG_OOM_SUBMITS): not submitted")
                logger.info("not promoted %s: %s", candidate.name, summary["policy"])
            elif r.should_submit and best is not None and (size >= best or n_site >= SITE_MAX):
                summary["should_submit"] = False
                summary["policy"] = (f"{key} already has a {best}-byte PoV ({n_site} "
                                     f"submitted); this one is {size} bytes: only a smaller "
                                     f"one is submitted")
                if r.stack_hash:
                    state["stack_site"].setdefault(r.stack_hash, key)
                logger.info("not promoted %s: %s", candidate.name, summary["policy"])
            elif r.should_submit:
                if heavy_class:
                    state["heavy_submits"] += 1
                if key:
                    state["site_best"][key] = min(size, best) if best is not None else size
                    state["site_count"][key] = n_site + 1
                    state["stack_site"][r.stack_hash] = key
                n = state["seen"].get(r.stack_hash, 0) + 1
                dest = _publish(r.pov, self.harness, r.stack_hash, n)
                state["seen"][r.stack_hash] = n
                summary["promoted"] = str(dest)
                logger.info("PROMOTED %s -> %s (%s, %s)", candidate.name, dest.name,
                            r.category, summary["policy"])
            else:
                if r.stack_hash:
                    state["rejections"][r.stack_hash] = (summary["policy"] or r.reason or "")[:160]
                _note_delta_miss(state, r, key, size)
                logger.info("not promoted %s: %s / %s", candidate.name, r.status,
                            summary["policy"] or r.reason)
            state["processed"][sha] = summary
            _save_state(state)
        if self.on_result:
            try:
                self.on_result(summary, export)
            except Exception:  # noqa: BLE001 - feedback is advisory
                logger.exception("on_result hook failed")
        return summary


# Delta fallback. Under CRC scoring an inaccurate PoV only lowers the accuracy
# multiplier on finder points, and with no CPV found there are none to lower:
# a confirmed crash withheld only because no frame is in the diff costs
# nothing to submit then, and may be the CPV (atlanta-faad2-delta-01's planted
# trap sits outside the diff). So when a delta run has submitted nothing by
# the finder's deadline, the best withheld crash sites go in after all.
FALLBACK_SITES = int(os.environ.get("CRC_FALLBACK_SITES", "2"))


def _note_delta_miss(state: dict, r, key: str, size: int) -> None:
    reason = (r.policy_verdict or {}).get("reason") or ""
    if not (key and r.status == crs.CONFIRMED and r.submittable and r.pov
            and reason.startswith(policy.DELTA_MISS)):
        return
    m = state["delta_miss"].get(key) or {"hits": 0}
    m["hits"] += 1
    if not m.get("pov") or (size and size < m.get("size", size + 1)):
        rank_key, rank_why = crs.rank_key(r)
        m.update(pov=r.pov, size=size, stack_hash=r.stack_hash, category=r.category,
                 why=reason[:200], rank=list(rank_key), rank_why=list(rank_why))
    state["delta_miss"][key] = m


def fallback(harness: str, *, sites: int = FALLBACK_SITES) -> list[str]:
    """Submit the best withheld delta crash sites (their smallest PoV), at
    most `sites`, if nothing at all has been submitted this run. Best is
    cc-fuzzer's crs.rank order (a write before a read before a missing
    terminator), then the most hits, then the smallest PoV."""
    if sites <= 0:
        return []
    out = []
    with _locked():
        state = _load_state()
        if any(state["seen"].values()) or state.get("fallback_done"):
            return []
        state["fallback_done"] = True
        ranked = sorted(state["delta_miss"].items(),
                        key=lambda kv: (tuple(-k for k in kv[1].get("rank") or ()),
                                        -kv[1].get("hits", 0), kv[1].get("size") or 0))
        for key, m in ranked[:sites]:
            if not Path(m["pov"]).is_file():
                continue
            h = m.get("stack_hash") or ""
            n = state["seen"].get(h, 0) + 1
            dest = _publish(m["pov"], harness, h, n)
            state["seen"][h] = n
            state["site_best"][key] = m.get("size") or 0
            state["site_count"][key] = state["site_count"].get(key, 0) + 1
            state["stack_site"][h] = key
            out.append(str(dest))
            logger.warning("delta fallback: nothing submitted this run; PROMOTED withheld "
                           "site %s (%d hits, %s bytes; %s) -> %s", key, m.get("hits", 0),
                           m.get("size"), "; ".join(m.get("rank_why") or ()), dest.name)
        _save_state(state)
    return out


def known_bugs() -> list[dict]:
    """The crash sites submitted so far this run (by the agent or the fuzzer),
    one per site: its key, the smallest PoV there, how many were submitted and
    under how many stack hashes.

    It reads without the lock: a triage holds the lock for its whole run, and
    on sqlite3 one minimization of a crafted SQL input (each hanging probe
    costs the replay timeout) can keep the finder's round loop, the round
    prompt and the agent's `crc-known-bugs` waiting until the run ends.
    _save_state() replaces the file atomically, so a reader sees the state
    before or after a write, never half of one."""
    state = _load_state()
    stacks: dict = {}
    for h, key in state["stack_site"].items():
        if state["seen"].get(h):
            stacks.setdefault(key, []).append(h)
    return [{"site": key, "smallest": state["site_best"][key],
             "submitted": state["site_count"].get(key, 0),
             "stack_hashes": sorted(stacks.get(key, []))}
            for key in sorted(state["site_best"])]


def known_main(argv=None) -> int:
    """crc-known-bugs: the bugs already submitted this run, one per line."""
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] in ("-h", "--help"):
        print(known_main.__doc__)
        return 0
    bugs = known_bugs()
    if not bugs:
        print("no bugs submitted yet")
    for b in bugs:
        print(f"- {b['site']}: smallest PoV {b['smallest']} bytes "
              f"({b['submitted']} submitted)")
    if bugs:
        print("A new crash site is worth most. For a site above, only an input smaller "
              "than its smallest PoV is still submitted.")
    return 0


def main(argv=None) -> int:
    """crc-promote-pov <candidate>... : triage each, promote the ones worth it."""
    ap = argparse.ArgumentParser(prog="crc-promote-pov", description=main.__doc__)
    ap.add_argument("candidates", nargs="+")
    ap.add_argument("--harness", default=os.environ.get("OSS_CRS_TARGET_HARNESS", ""))
    a = ap.parse_args(argv)
    if not a.harness:
        print("crc-promote-pov: no harness (--harness or OSS_CRS_TARGET_HARNESS)", file=sys.stderr)
        return 2
    from cc_fuzzer_crc import campaign, cullflow
    c = campaign.load()
    cfg = campaign.config(c)
    p = Promoter(harness=a.harness, config=cfg, campaign=c,
                 delta_diff=os.environ.get("CRC_DELTA_DIFF") or None,
                 intake=lambda: cullflow.latest_intake(c),
                 on_result=lambda s, e: cullflow.feedback_from_triage(c, e))
    rc = 0
    for cand in a.candidates:
        s = p.process(cand)
        print(json.dumps({k: s.get(k) for k in ("candidate", "status", "category", "stack_hash",
                                                 "top_frame", "should_submit", "promoted",
                                                 "policy", "reason",
                                                 "cached") if s.get(k) not in (None, "")}))
        rc = rc or (0 if s.get("should_submit") or s.get("cached") else 1)
    return rc


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    raise SystemExit(main())

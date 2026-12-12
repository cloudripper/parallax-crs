"""The card sweep: a fast model's first look at the head of the queue.

Full mode only. Once the cull ranking lands, the first CRC_CARD_SWEEP_N (100)
cards of cc-fuzzer's queue, each with its function's source, go to the fast
model (CRC_TRIAGE_MODEL, default ANTHROPIC_DEFAULT_SONNET_MODEL) in windows of
10, several at a time, with no tools. Each card gets a 0-10 score; the queue
then puts the high ones first and the zeros behind the scored head
(`queue.order(..., triage=)`), and leaves every other card where cull put it.

Static ranking alone can leave a real bug deep in a full-mode queue; a cheap
model reading each card's function moves such cards to the head for a few
cents and a few minutes per target.

The sweep runs beside the rounds and never blocks one: until its file lands,
rounds use cull's order. A failed window leaves its cards unscored (not
moved); a failed sweep leaves no file. The scores never reach cull's feedback.

    run(candidates, config=, source_root=, out=)  -> summary (writes `out`)
    load(path)                                    -> {candidate_id: score}
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterable, Mapping

logger = logging.getLogger("cc_fuzzer_crc.cardsweep")

SWEEP_ENV = "CRC_CARD_SWEEP"            # "0": off
N_ENV, JOBS_ENV = "CRC_CARD_SWEEP_N", "CRC_CARD_SWEEP_JOBS"
MODEL_ENV = "CRC_TRIAGE_MODEL"
DEADLINE_ENV = "CRC_CARD_SWEEP_MAX_S"
# "1" streams the replies. Off by default: a streamed Flash window costs the
# LiteLLM proxy ~95% of a core (it relays every reasoning token), so a streamed
# sweep beside the workers stalls them; not streamed, 4 windows at once add
# ~17%, and a window answers in ~78 s rather than ~140 s
STREAM_ENV = "CRC_CARD_SWEEP_STREAM"
WINDOW = 10
# Flash reasons at length (~50k tokens on a window of 10); a lower cap ends
# the reply before the scores
MAX_TOKENS = 60000
CALL_TIMEOUT_S = 900
RETRIES = 3
SCHEMA = "crc-card-sweep/v1"


def enabled() -> bool:
    return os.environ.get(SWEEP_ENV, "1") != "0"


def model() -> str | None:
    return (os.environ.get(MODEL_ENV) or os.environ.get("ANTHROPIC_DEFAULT_SONNET_MODEL")
            or "").strip() or None


def gateway() -> tuple[str, str] | None:
    """(chat-completions URL, key) from the CRS's LiteLLM settings, or None."""
    base = (os.environ.get("OSS_CRS_LLM_API_URL") or "").rstrip("/")
    key = os.environ.get("OSS_CRS_LLM_API_KEY") or ""
    kf = os.environ.get("OSS_CRS_LLM_API_KEY_FILE")
    if kf and not key:
        try:
            key = Path(kf).read_text().strip()
        except OSError:
            key = ""
    if not base or not key:
        return None
    return base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions"), key


def ask(url: str, key: str, model_id: str, text: str, *, timeout: float = CALL_TIMEOUT_S,
        stream: bool | None = None) -> tuple[str, dict]:
    """One chat completion: (reply text, usage); streamed only with
    CRC_CARD_SWEEP_STREAM=1 (or `stream`). A reply with no finish reason, or an
    error, raises (so the window is retried). A stream that ends
    without a finish reason, or carries an error event, raises (so the window
    is retried): a LiteLLM proxy turns an upstream stream cut short into a
    clean end with no content (a direct connection raises on the short read
    instead)."""
    if stream is None:
        stream = os.environ.get(STREAM_ENV, "0") == "1"
    if not stream:
        return _ask_plain(url, key, model_id, text, timeout=timeout)
    body = {"model": model_id, "messages": [{"role": "user", "content": text}], "stream": True,
            "max_tokens": MAX_TOKENS, "stream_options": {"include_usage": True}}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    out, usage, finished = [], {}, None
    reasoning, events, last = 0, 0, None
    with urllib.request.urlopen(req, timeout=timeout) as r:
        for raw in r:
            ln = raw.decode("utf-8", "replace").strip()
            if not ln.startswith("data:") or ln == "data: [DONE]":
                continue
            try:
                ev = json.loads(ln[5:])
            except ValueError:
                continue
            if ev.get("error"):
                raise OSError(f"stream error: {str(ev['error'])[:200]}")
            usage = ev.get("usage") or usage
            events, last = events + 1, ev
            for ch in ev.get("choices") or []:
                d = ch.get("delta") or {}
                out.append(d.get("content") or "")
                reasoning += len(d.get("reasoning_content") or d.get("reasoning") or "")
                finished = ch.get("finish_reason") or finished
    if not finished:
        raise OSError("stream ended without a finish reason")
    return "".join(out), {**usage, "finish_reason": finished, "reasoning_chars": reasoning,
                          "events": events, "last_event": _shape(last)}


def _ask_plain(url: str, key: str, model_id: str, text: str, *, timeout: float) -> tuple[str, dict]:
    """One chat completion, not streamed: (reply text, usage), as ask()."""
    body = {"model": model_id, "messages": [{"role": "user", "content": text}], "stream": False,
            "max_tokens": MAX_TOKENS}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        try:
            doc = json.loads(r.read())
        except ValueError as e:
            raise OSError(f"reply is not JSON: {e}") from None
    if not isinstance(doc, dict) or doc.get("error"):
        raise OSError(f"reply error: {str((doc or {}).get('error') if isinstance(doc, dict) else doc)[:200]}")
    ch = (doc.get("choices") or [{}])[0] or {}
    finished = ch.get("finish_reason")
    if not finished:
        raise OSError("reply without a finish reason")
    m = ch.get("message") or {}
    return m.get("content") or "", {**(doc.get("usage") or {}), "finish_reason": finished,
                                    "reasoning_chars": len(m.get("reasoning_content")
                                                           or m.get("reasoning") or ""),
                                    "events": 1, "last_event": _shape(doc)}


def _shape(ev) -> str:
    """A stream event with its text taken out (content, reasoning): what is
    left says how the stream ended, for a reply that came back empty."""
    if not isinstance(ev, dict):
        return ""
    ev = json.loads(json.dumps(ev))
    for ch in ev.get("choices") or []:
        for d in (ch.get("delta") or {}, ch.get("message") or {}):
            for k in ("content", "reasoning_content", "reasoning"):
                if d.get(k):
                    d[k] = f"<{len(d[k])} chars>"
    return json.dumps(ev)[:400]


def _price(usage: dict, model_id: str, config: Mapping) -> None:
    """usage["cost"] from the profile's pricing when the replies carried none
    (the CRS gateway sends no cost in the stream, so its figure would read
    0.0), with usage["cost_source"] saying which. Only replies
    that completed are counted: an attempt cut short or refused reports no
    tokens, so LiteLLM's own spend on the key stays the authority."""
    if usage.get("cost"):
        usage["cost_source"] = "gateway"
        return
    from cc_fuzzer_core import models
    try:
        mm = models.load(dict(config))
    except models.ModelsError:
        return
    key = mm.price_key(model_id)
    if key and (usage["prompt_tokens"] or usage["completion_tokens"]):
        usage["cost"] = round(mm.cost(usage["prompt_tokens"], usage["completion_tokens"],
                                      model=model_id), 4)
        usage["cost_source"] = f"pricing:{key}"


def run(candidates: Iterable[Mapping], *, config: Mapping, source_root, out: Path,
        n: int | None = None, jobs: int | None = None, deadline_s: float | None = None,
        stop: threading.Event | None = None, asker=None, progress: dict | None = None,
        start: int = 0, merge: bool = False) -> dict:
    """Score the first `n` cards of the full-mode queue and write `out`
    (atomically, once). Returns the summary written (no `scores` when nothing
    was scored; then no file is written). `progress`, if given, gets
    `windows` and `answered` (windows scored so far) while the sweep runs.
    `start`: score cards start+1..n only (a later stage of a wide sweep);
    `merge`: keep the scores already in `out` and add these to them."""
    from cc_fuzzer_core.integrations.cull import queue, triage, settings
    t0 = time.monotonic()
    n = int(n or os.environ.get(N_ENV) or 100)
    jobs = int(jobs or os.environ.get(JOBS_ENV) or 10)
    deadline = t0 + float(deadline_s or os.environ.get(DEADLINE_ENV) or 2400)
    candidates = list(candidates)
    head = queue.order(candidates, config=config)["queue"][:n][max(0, start):]
    st = settings(config)
    wins = triage.windows(head, candidates, source_root, size=WINDOW,
                          card_tokens=int(st["card_max_tokens"]), max_hints=int(st.get("card_max_hints", 8)))
    if asker is None:
        gw, mid = gateway(), model()
        if not gw or not mid:
            logger.warning("card sweep skipped: no gateway or model")
            return {"schema": SCHEMA, "skipped": "no gateway or model"}
        def asker(text, timeout):
            return ask(gw[0], gw[1], mid, text, timeout=timeout)
    else:
        mid = "test"
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "cost": 0.0}
    lock = threading.Lock()
    if progress is not None:
        progress.update(windows=len(wins), answered=0)

    def one(win):
        nums, text = win
        t1, info = time.monotonic(), {"cards": f"{nums[0]}-{nums[-1]}", "attempts": 0, "error": None}

        def done(got):
            info.update(scored=len(got or {}), seconds=round(time.monotonic() - t1))
            return nums, got, info
        for attempt in range(RETRIES):
            left = deadline - time.monotonic()
            if (stop is not None and stop.is_set()) or left < 30:
                return done(None)
            info["attempts"] = attempt + 1
            try:
                reply, u = asker(text, min(CALL_TIMEOUT_S, left))
            except Exception as e:  # noqa: BLE001 - 429s and drops: back off, then give up
                logger.info("card sweep window %d-%d: %s (attempt %d)", nums[0], nums[-1], e, attempt + 1)
                info["error"] = str(e)[:120]
                wait = 20 * (attempt + 1)
                if stop.wait(wait) if stop is not None else time.sleep(wait):
                    return done(None)
                continue
            with lock:
                for k in usage:
                    usage[k] += (u or {}).get(k) or 0
            got = triage.parse(reply, nums)
            info.update(finish=(u or {}).get("finish_reason"), reply_chars=len(reply or ""),
                        prompt_chars=len(text), reasoning_chars=(u or {}).get("reasoning_chars"),
                        completion_tokens=(u or {}).get("completion_tokens"))
            if got:
                if progress is not None:
                    with lock:
                        progress["answered"] = progress.get("answered", 0) + 1
                return done(got)
            # a reply can end with a finish reason and no score in it (no
            # error): asked again, like a stream cut short
            info["error"] = f"no scores in the reply ({len(reply or '')} chars)"
            info["last_event"] = (u or {}).get("last_event")
            # the shape goes on the line itself: a run that stops early never
            # writes the summary
            logger.info("card sweep window %d-%d: %s (attempt %d; %s)", nums[0], nums[-1],
                        info["error"], attempt + 1, json.dumps({
                            "s": round(time.monotonic() - t1), "prompt_chars": len(text),
                            **{k: (u or {}).get(k) for k in ("finish_reason", "reasoning_chars",
                                                             "events", "prompt_tokens",
                                                             "completion_tokens", "last_event")}}))
            wait = 20 * (attempt + 1)
            if stop.wait(wait) if stop is not None else time.sleep(wait):
                return done(None)
        return done(None)

    scores, failed, log = {}, 0, []
    with ThreadPoolExecutor(max(1, jobs)) as ex:
        for nums, got, info in ex.map(one, wins):
            log.append(info)
            if got is None:
                failed += 1
                continue
            for k, s in got.items():
                scores[head[k - 1]["candidate_id"]] = s
    _price(usage, mid, config)
    doc = {"schema": SCHEMA, "model": mid, "cards": len(head), "windows": len(wins),
           "failed_windows": failed, "scored": len(scores),
           "promoted": sum(s >= float(st.get("triage_promote", 6)) for s in scores.values()),
           "demoted": sum(s <= float(st.get("triage_demote", 0)) for s in scores.values()),
           "seconds": round(time.monotonic() - t0), "usage": usage,
           # per window: cards, attempts, cards scored, seconds, last error
            # (without it, unscored cards from empty replies are invisible)
           "window_log": log}
    logger.info("card sweep: %s", json.dumps(doc))
    if not scores:
        return doc
    out = Path(out)
    if merge:
        scores = {**load(out), **scores}
    doc["scores"] = scores
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(doc))
    tmp.replace(out)
    return doc


def load(path) -> dict:
    """{candidate_id: score} from a sweep file; {} when there is none or it is
    unreadable."""
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        return {}
    s = doc.get("scores")
    return {str(k): float(v) for k, v in s.items()
            if isinstance(v, (int, float))} if isinstance(s, dict) else {}

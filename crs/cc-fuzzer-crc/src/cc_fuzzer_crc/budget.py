"""Spend: ledger rows from each Claude CLI run, the guard, budget errors.

Model calls happen inside the `claude -p` subprocess, so the driver records
them after the fact from the CLI's stream-json log:

  * the `result` event's `modelUsage` when the run finished (per model,
    subagents included), else
  * the assistant messages' usage in the log (a killed run has no result)

one ledger row per model, `source="driver"`, call_id `<session>:<model>`.

Two spend numbers exist:

  * LiteLLM's own spend on this container's key (`/key/info`): the number
    the hard `max_budget` is enforced against. Used whenever it is reachable.
  * the cc-fuzzer ledger, priced by the profile's `models.pricing`: the
    fallback when LiteLLM is not reachable. Advisory only: the model ids are
    aliases the gateway maps to whatever it likes (a "deepseek" alias may be
    served by another model at another price), so the ledger never overrides
    LiteLLM's figure: a stale price table would end the model rounds early.

A provider refusal (LiteLLM's budget error in the CLI's output) and a local
guard trip both mean the same thing: stop calling models, keep doing the
deterministic work. Neither is retried.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from cc_fuzzer_core import errors, ledger

logger = logging.getLogger("cc_fuzzer_crc.budget")

LITELLM_TTL_S = 30


def _n(d: Mapping, *keys) -> int:
    for k in keys:
        try:
            v = d.get(k)
            if v is not None:
                return int(v)
        except (TypeError, ValueError):
            continue
    return 0


def usages(stream_log, result_event: Mapping | None = None) -> list[ledger.Usage]:
    """Per-model usage of one CLI run."""
    mu = (result_event or {}).get("modelUsage")
    if isinstance(mu, Mapping) and mu:
        out = []
        for model, u in sorted(mu.items()):
            if not isinstance(u, Mapping):
                continue
            out.append(ledger.Usage(_n(u, "inputTokens", "input_tokens"),
                                    _n(u, "outputTokens", "output_tokens"),
                                    _n(u, "cacheReadInputTokens", "cache_read_input_tokens"),
                                    _n(u, "cacheCreationInputTokens",
                                       "cache_creation_input_tokens"),
                                    model))
        if out:
            return out
    if not stream_log or not Path(stream_log).is_file():
        return []
    by_model: dict = {}
    for u in ledger.transcript_messages(stream_log):
        m = u.model or ""
        p = by_model.get(m, ledger.Usage(model=u.model))
        by_model[m] = ledger.Usage(p.tokens_in + u.tokens_in, p.tokens_out + u.tokens_out,
                                   p.cache_read + u.cache_read, p.cache_write + u.cache_write,
                                   u.model)
    return [by_model[k] for k in sorted(by_model)]


def result_event(stream_log) -> dict | None:
    """The last `result` event in a stream-json log, or None."""
    if not stream_log or not Path(stream_log).is_file():
        return None
    last = None
    with open(stream_log, errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict) and d.get("type") == "result":
                last = d
    return last


def reached_model(stream_log) -> bool:
    """True when a CLI run got at least one reply from a real model.

    Not the ledger rows: through LiteLLM the per-message usage in stream-json
    can be all zeros (only the final `result` event carries real counts), so a
    run stopped before its result looks unbilled although it spent money. The
    CLI's own error replies carry model "<synthetic>" and do not count."""
    if not stream_log or not Path(stream_log).is_file():
        return False
    with open(stream_log, errors="replace") as f:
        for line in f:
            if '"assistant"' not in line:
                continue
            try:
                d = json.loads(line[line.find("{"):])
            except ValueError:
                continue
            msg = d.get("message") if isinstance(d, dict) and d.get("type") == "assistant" else None
            model = (msg or {}).get("model") or ""
            if model and model != "<synthetic>":
                return True
    return False


def record(c, *, agent: str, scope: str, call_id: str, stream_log,
           result: Mapping | None = None) -> list[dict]:
    """Append one ledger row per model; returns the rows appended."""
    result = result if result is not None else result_event(stream_log)
    rows = []
    for u in usages(stream_log, result):
        if not u.billable:
            continue
        a = ledger.append(c, agent=agent, usage=u, source=ledger.DRIVER,
                          call_id=f"{call_id}:{u.model or 'unknown'}",
                          transcript=str(stream_log) if stream_log else None, scope=scope)
        if a.appended:
            rows.append(a.row)
    return rows


def litellm_key_info(timeout: float = 5.0) -> dict | None:
    """{spend, max_budget} for this container's LiteLLM key, or None."""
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
    if base.endswith("/v1"):
        base = base[:-3]
    req = urllib.request.Request(f"{base}/key/info", headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            doc = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:  # noqa: BLE001 - advisory
        logger.debug("litellm /key/info unavailable: %s", e)
        return None
    info = doc.get("info") if isinstance(doc, Mapping) else None
    info = info if isinstance(info, Mapping) else doc
    try:
        spend = float(info.get("spend") or 0.0)
    except (TypeError, ValueError, AttributeError):
        return None
    mb = info.get("max_budget")
    try:
        mb = float(mb) if mb is not None else None
    except (TypeError, ValueError):
        mb = None
    return {"spend": spend, "max_budget": mb}


@dataclass
class Budget:
    """One node's cap. `cap_usd` defaults to LiteLLM's max_budget when known."""
    campaign: object
    scope: str
    cap_usd: float
    reserve: float = 0.12
    _ll: tuple = (0.0, None)
    # (LiteLLM spend, ledger spend) at the last good /key/info read. The
    # ledger can price GLM rounds at about 3x LiteLLM's figure ($20.83 against
    # $6.88 for one run), so it only fills in the spend since that read.
    _seen: tuple | None = None

    def _litellm(self) -> dict | None:
        ts, info = self._ll
        if time.monotonic() - ts > LITELLM_TTL_S:
            info = litellm_key_info()
            self._ll = (time.monotonic(), info)
        return info

    def ledger_spent(self) -> float:
        return ledger.spend(self.campaign, scope=self.scope).usd

    def spent(self) -> float:
        """LiteLLM's spend on this key when reachable; else its last figure
        plus what the ledger counted since; else the ledger's."""
        info = self._litellm()
        if info is not None:
            spend = info.get("spend") or 0.0
            self._seen = (spend, self.ledger_spent())
            return spend
        if self._seen is not None:
            spend, at = self._seen
            return spend + max(0.0, self.ledger_spent() - at)
        return self.ledger_spent()

    def cap(self) -> float:
        info = self._litellm() or {}
        mb = info.get("max_budget")
        return min(self.cap_usd, mb) if mb else self.cap_usd

    def limit(self) -> float:
        return self.cap() * (1.0 - self.reserve)

    def remaining(self) -> float:
        return max(0.0, self.limit() - self.spent())

    def fraction_left(self) -> float:
        lim = self.limit()
        return 0.0 if lim <= 0 else max(0.0, min(1.0, self.remaining() / lim))

    def guard(self) -> float:
        """Raise errors.CapReached when spend has reached the limit; else the
        USD left. Without LiteLLM's figure the ledger's own guard runs first,
        so its event log shows the same trip. With it, the ledger's guard does
        not run: its prices can run well above LiteLLM's (several times over
        for a gateway alias served by a cheaper model) and would end the
        model rounds early."""
        if self._litellm() is None and self._seen is None:
            ledger.guard(self.campaign, cap_usd=self.cap(), reserve=self.reserve,
                         scope=self.scope)
        spent, lim = self.spent(), self.limit()
        if spent >= lim:
            raise errors.CapReached(f"spend {spent:.2f} USD reached the limit {lim:.2f}",
                                    scope=self.scope, spent=spent, limit=lim)
        return lim - spent

    def status(self) -> dict:
        info = self._litellm()
        return {"scope": self.scope, "ledger_usd": round(self.ledger_spent(), 4),
                "litellm": info, "cap_usd": self.cap(), "reserve": self.reserve,
                "limit_usd": round(self.limit(), 4), "remaining_usd": round(self.remaining(), 4)}


_POLICY = re.compile(r"Usage Policy|"
                     r"unable to respond to this request", re.I)
_ERROR_RESULT = re.compile(r'"type"\s*:\s*"result".*"is_error"\s*:\s*true|'
                           r'"is_error"\s*:\s*true.*"type"\s*:\s*"result"')
# The CLI's own --max-budget-usd stop: a local per-round cap, not the provider.
_CLI_CAP = re.compile(r'"subtype"\s*:\s*"error_max_budget_usd"')


def refusal(text: str) -> errors.BudgetExhausted | None:
    """The provider's budget refusal in a CLI run's output, or None.

    Only the CLI's own error lines count (tool output may mention budgets), and
    the CLI's per-round `error_max_budget_usd` stop is not a refusal: matching
    it as one would end the model rounds after the first round."""
    lines = [_CLI_CAP.sub("", ln) for ln in (text or "")[-16000:].splitlines()
             if "API Error" in ln or _ERROR_RESULT.search(ln)]
    if not lines:
        return None
    return errors.as_budget_exhausted(RuntimeError("\n".join(lines)[-4000:]))


_MODEL_ENVS = ("ANTHROPIC_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL",
               "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
               "ANTHROPIC_DEFAULT_FABLE_MODEL")


def cli_can_price() -> bool:
    """True when every model alias the CLI may call is a Claude model it has
    prices for. Other ids (GLM, DeepSeek, Qwen, ...) are priced at a default
    rate, measured ~8x LiteLLM's real spend, so `--max-budget-usd` would end
    rounds early; RoundLimit caps those on real spend instead."""
    models = [os.environ.get(k) for k in _MODEL_ENVS if os.environ.get(k)]
    return bool(models) and all(m.startswith("claude-") for m in models)


class RoundLimit:
    """`should_stop` callback for one CLI round: a reason string once LiteLLM's
    real spend on this container's key has grown by `usd` since the round
    started, else None. Inert when /key/info is unreachable."""

    def __init__(self, usd: float, *, poll_s: float = 15.0):
        self.usd, self.poll_s = usd, poll_s
        info = litellm_key_info()
        self.start = info["spend"] if info else None
        self._next = time.monotonic() + poll_s

    def __call__(self) -> str | None:
        if self.start is None or time.monotonic() < self._next:
            return None
        self._next = time.monotonic() + self.poll_s
        info = litellm_key_info()
        used = (info["spend"] - self.start) if info else 0.0
        if used >= self.usd:
            return f"round spend {used:.3f} USD reached its cap {self.usd:.2f} USD (LiteLLM)"
        return None


def policy_refusal(text: str) -> str | None:
    """The line of a CLI run's output where the provider declined the request
    under its usage policy, or None. Not a budget refusal: the budget is left,
    but retrying the same request at once gets the same answer."""
    for ln in reversed((text or "")[-16000:].splitlines()):
        # only the CLI's own error lines: tool output (source files, logs) may
        # mention a usage policy without anything having been declined
        if not ("API Error" in ln or _ERROR_RESULT.search(ln)):
            continue
        if _POLICY.search(ln):
            return ln.strip()[:300]
    return None


# A short final answer that is only a decline. Through the gateway,
# claude-opus-5 can answer the API's refusal test string with "I can't help
# with this request." and stop_reason end_turn, not as a refusal.
_DECLINE = re.compile(
    r"^\W*(?:I['’]?m sorry(?:,?\s*(?:but\s+)?|[^.!]*[.!]\s*))?"
    r"(?:I(?:['’]m| am)? (?:not able|unable|can['’]?t|cannot|won['’]?t|will not)(?: to)? "
    r"(?:help|assist|comply|provide|do (?:this|that))"
    r"|I (?:must|have to|need to) decline)", re.I)
DECLINE_MAX_CHARS = 600


def guardrail(text: str, answer: str | None = None) -> str | None:
    """Why a CLI run's model declined it under a guardrail, or None.

    `text` is the end of its stream log and `answer` its final answer. Each
    form a decline takes: the CLI's usage-policy error (policy_refusal); a
    last message that stopped with stop_reason "refusal", or the CLI's
    model_refusal_no_fallback event (a refusal the CLI did not retry on
    another model; once it retried, later messages follow and nothing is
    reported); a short final answer that is only a decline."""
    hard = policy_refusal(text)
    if hard:
        return hard
    last = None
    for ln in (text or "").splitlines():
        # a cheap filter; tool output that quotes these is a "user" event
        if "refusal" not in ln and '"assistant"' not in ln:
            continue
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if ev.get("type") == "assistant":
            last = "stop_reason refusal" if (ev.get("message") or {}).get("stop_reason") == "refusal" else None
        elif ev.get("type") == "system" and ev.get("subtype") == "model_refusal_no_fallback":
            last = f"model_refusal_no_fallback: {str(ev.get('content') or '')[:200]}"
    if last:
        return last
    a = (answer or "").strip()
    if a and len(a) <= DECLINE_MAX_CHARS and _DECLINE.match(a):
        return f"declined: {a[:200]}"
    return None


def note_exhausted(c, *, agent: str, scope: str, reason: str) -> None:
    try:
        ledger.record_exhausted(c, agent=agent, reason=reason, scope=scope)
    except Exception:  # noqa: BLE001 - the log line is advisory
        logger.exception("could not record budget exhaustion")

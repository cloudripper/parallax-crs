"""What the scorer counts as a crash on this harness, and which hangs and OOMs
we submit.

CRSBench replays a PoV through the base-runner's run_fuzzer, which passes
FUZZER_ARGS="-rss_limit_mb=2560 -timeout=25" and then the harness's own
`.options` [libfuzzer] section; any non-zero exit but 124 (its own outer
limit) and leak-only output is a crash, matched to a CPV by the patched builds
alone. So beside memory errors and aborts:

    a hang        an input running past the timeout (25 s unless `.options`
                  sets one) exits with libFuzzer's timeout report; it scores
                  unless `.options` sets timeout_exitcode=0 (many harnesses
                  do) or timeout=0
    an OOM        RSS past 2,560 MB, or one malloc past the malloc limit (the
                  RSS limit unless set); it scores unless `.options` turns the
                  limits off (rss_limit_mb=0 and no malloc limit) or sets
                  error_exitcode=0

Slow benign code is common (lcms: 351 inputs past 25 s in 85 min), and every
one submitted that the all-patched build also hits is an UNINTENDED_CRASH.
So each class has a mode, CRC_ACCEPT_HANGS / CRC_ACCEPT_OOMS:

    off      never submitted
    delta    delta mode only, and the policy still wants a frame in the
             diff (the default)
    all      full scans too (still with a frame in the target's code)
"""
from __future__ import annotations

import configparser
import os
from dataclasses import dataclass
from pathlib import Path

from cc_fuzzer_crc import paths

SCORER_TIMEOUT_S = 25
SCORER_RSS_MB = 2560
# the libFuzzer flags the scorer replays with: our replays use them too, so a
# hang is reported by libFuzzer with a stack, as the scorer will see it
SCORER_ARGS = (f"-timeout={SCORER_TIMEOUT_S}", f"-rss_limit_mb={SCORER_RSS_MB}")

HANG, OOM = "hang", "oom"
MODES = ("off", "delta", "all")
DEFAULT_MODE = "delta"
_ENV = {HANG: "CRC_ACCEPT_HANGS", OOM: "CRC_ACCEPT_OOMS"}
# cc-fuzzer's classify categories / causes for each class
CATEGORY = {"timeout": HANG, "oom": OOM}


def mode(kind: str) -> str:
    v = (os.environ.get(_ENV[kind]) or DEFAULT_MODE).strip().lower()
    return v if v in MODES else DEFAULT_MODE


@dataclass(frozen=True)
class Limits:
    timeout_s: int = SCORER_TIMEOUT_S
    hangs_score: bool = True
    ooms_score: bool = True
    why: str = "base-runner defaults (-timeout=25 -rss_limit_mb=2560)"


def limits(harness: str, out: Path | None = None) -> Limits:
    """The scorer's limits for `harness`, from <out>/<harness>.options."""
    p = Path(out or paths.OUT) / f"{harness}.options"
    if not harness or not p.is_file():
        return Limits()
    cp = configparser.ConfigParser()
    try:
        cp.read_string(p.read_text(errors="replace"))
    except configparser.Error:
        return Limits(why=f"{p.name} unreadable: base-runner defaults")
    o = dict(cp.items("libfuzzer")) if cp.has_section("libfuzzer") else {}

    def num(key, default):
        try:
            return int(str(o.get(key, default)).strip())
        except ValueError:
            return default
    timeout = num("timeout", SCORER_TIMEOUT_S)
    hangs = timeout > 0 and num("timeout_exitcode", 70) != 0
    rss, malloc = num("rss_limit_mb", SCORER_RSS_MB), num("malloc_limit_mb", 0)
    ooms = (rss > 0 or malloc > 0) and num("error_exitcode", 77) != 0
    why = ", ".join(f"{k}={o[k]}" for k in ("timeout", "timeout_exitcode", "rss_limit_mb",
                                             "malloc_limit_mb", "error_exitcode") if k in o)
    return Limits(timeout_s=timeout or SCORER_TIMEOUT_S, hangs_score=hangs, ooms_score=ooms,
                  why=f"{p.name}: {why}" if why else f"{p.name}: no limit overrides")


def harness() -> str:
    return os.environ.get("OSS_CRS_TARGET_HARNESS", "")


def accepts(kind: str, *, delta: bool, harness_name: str | None = None,
            out: Path | None = None) -> tuple[bool, str]:
    """Whether a confirmed hang/OOM may be submitted in this run, and why."""
    m = mode(kind)
    if m == "off":
        return False, f"{_ENV[kind]}=off"
    if m == "delta" and not delta:
        return False, f"{kind}s are submitted in delta runs only ({_ENV[kind]}=delta)"
    lim = limits(harness_name if harness_name is not None else harness(), out)
    scores = lim.hangs_score if kind == HANG else lim.ooms_score
    if not scores:
        return False, f"a {kind} does not score on this harness ({lim.why})"
    return True, f"a {kind} scores on this harness ({lim.why}); {_ENV[kind]}={m}"


def wanted(kind: str, *, delta: bool) -> bool:
    """Whether this class can be submitted here at all: the promoter's screen
    lets it through to triage only then."""
    return accepts(kind, delta=delta)[0]

"""Patcher: what the PoVs are, which candidate patch to submit, and the one write.

    triage_povs()   crs.triage on the base build for every provided PoV
                    (local; nothing is submitted from here): frames, category,
                    excerpt, and the sensitivity map of each
    clusters()      crs.cluster over those exports (largest first); its
                    representative (the shortest, minimized PoV) is what the
                    prompt describes, and its sensitivity map drives the
                    neighbours gate
    validate()      crs.check_patch against ALL provided PoVs plus the
                    representative, through the libCRS runners (runners.py)
    choose()        "fixes" only; clean scope first, then fewest unverified
                    steps, then the smallest diff
    submit_once()   the single write into /patches (CRC keeps the first file)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from cc_fuzzer_core import crs

from cc_fuzzer_crc import libcrs, paths

logger = logging.getLogger("cc_fuzzer_crc.patchsel")

# offsets the neighbours gate replays (two mutations each, one run-pov per
# mutation against the rebuild): bounds first, then load-bearing bytes
NEIGHBOUR_MAX_OFFSETS = int(os.environ.get("CRC_NEIGHBOUR_MAX_OFFSETS", "24"))

# paths a fix must not touch: the harness, tests, and the build
_HARNESS_RE = re.compile(r"(^|/)(fuzz(ers?|ing|tests?)?|oss-fuzz)(/|$)|"
                         r"(^|/)(fuzz_[^/]+|[^/]*_?fuzzer\.[a-z+]+|[^/]*_fuzz\.[a-z+]+)$", re.I)
_TEST_RE = re.compile(r"(^|/)(tests?|testing|testsuite|unittests?)(/|$)|(^|/)test_[^/]+$|"
                      r"_test\.[a-z]+$", re.I)
_BUILD_RE = re.compile(r"(^|/)(Makefile(\.am|\.in)?|CMakeLists\.txt|configure(\.ac|\.in)?|"
                       r"meson\.build|build\.sh|Dockerfile|BUILD(\.bazel)?|[^/]+\.cmake|"
                       r"project\.yaml)$|(^|/)\.github/", re.I)


def replay_verifier(finding: Mapping, ctx: Mapping) -> dict:
    """Local confirmation for the patcher: the PoVs are handed to it by the
    OSS-CRS framework (already confirmed upstream), so a deterministic replay
    is enough to map their bytes."""
    rep = ctx.get("replay") or {}
    if rep.get("verdict") == "crash":
        return {"status": "confirmed", "reason": "replays on the base build"}
    return {"status": "inconclusive", "reason": f"replay verdict {rep.get('verdict')!r}"}


def triage_config(config: Mapping) -> dict:
    cfg = json.loads(json.dumps(dict(config)))
    cfg["verification"] = {"final_step": "python:cc_fuzzer_crc.patchsel:replay_verifier"}
    cfg.pop("submission", None)
    (cfg.get("build") or {}).pop("verify_variant_source", None)
    return cfg


def triage_povs(harness: str, povs, *, config: Mapping, campaign) -> list[dict]:
    """triage-export/v1 per PoV; a PoV the local build cannot replay still
    gets a row (status says why), so nothing is silently dropped."""
    binary = paths.OUT / harness
    out = []
    if not (binary.is_file() and os.access(binary, os.X_OK)):
        logger.warning("no local harness binary %s; skipping local triage", binary)
        return out
    work = paths.crc_dir() / "povs"
    work.mkdir(parents=True, exist_ok=True)
    cfg = triage_config(config)
    for p in povs:
        copy = work / Path(p).name
        shutil.copyfile(p, copy)
        try:
            r = crs.triage({"harness_binary": str(binary)}, str(copy), harness=harness,
                           config=cfg, campaign=campaign)
            d = r.as_dict()
        except Exception as e:  # noqa: BLE001 - context, never a gate
            logger.warning("local triage of %s failed: %s", p, e)
            d = {"schema": "triage-export/v1", "status": "error", "reason": str(e),
                 "pov": str(copy)}
        d["provided_pov"] = str(p)
        out.append(d)
    return out


def clusters(exports) -> list:
    return crs.cluster([e for e in exports if e.get("status") == "confirmed"])


def representative(exports, cls) -> dict | None:
    """The export of the largest cluster's representative, or None."""
    if not cls:
        return None
    rep = cls[0].povs[0]
    return next((e for e in exports if e.get("pov") == rep), None)


def _marks(sens) -> int:
    return sum(1 for m in ((sens or {}).get("mask") or "") if m in "#~")


def neighbour_basis(harness: str, rep: Mapping, config: Mapping) -> tuple[str, dict | None]:
    """(pov, sensitivity) for the neighbours gate, which replays single-byte
    variants of the FIRST PoV at the bytes its map marks.

    Minimization can delete a bound: `PX\\x09` + 9 bytes (length 9 overflows
    an 8-byte buffer by one) minimizes to `PX` + 10 bytes, where the length
    is whatever byte came next, and the `~` on it is gone. So when the
    representative's original is small enough to map in full, it is mapped
    too, and whichever map marks more bytes is used, with its own PoV.
    """
    pov, sens = rep.get("pov") or "", rep.get("sensitivity") or None
    orig = rep.get("original_pov") or ""
    from cc_fuzzer_core import determinism, minimize
    probes = int(determinism.resolve(config)["sensitivity_max_probes"])
    try:
        small = orig and orig != pov and Path(orig).stat().st_size * 2 <= probes
    except OSError:
        small = False
    if small:
        try:
            s2 = minimize.sensitivity({"harness_binary": str(paths.OUT / harness)}, orig,
                                      harness=harness, stack_hash=rep.get("stack_hash") or "",
                                      max_probes=probes).as_dict()
            if _marks(s2) > _marks(sens):
                return orig, s2
        except Exception as e:  # noqa: BLE001 - an improvement, never a gate
            logger.info("sensitivity of the original %s failed: %s", orig, e)
    return pov, sens


def bounded_sensitivity(sens: Mapping | None, max_offsets: int = NEIGHBOUR_MAX_OFFSETS):
    """The sensitivity map with at most `max_offsets` marked bytes, bounds
    (`~`) kept before load-bearing (`#`): the neighbours gate costs two
    run-pov calls per marked byte against the sidecar."""
    if not sens or not sens.get("mask"):
        return sens
    mask = list(sens["mask"])
    tilde = [i for i, m in enumerate(mask) if m == "~"]
    hashes = [i for i, m in enumerate(mask) if m == "#"]
    keep = set((tilde + hashes)[:max_offsets])
    trimmed = "".join(m if (m not in "#~" or i in keep) else "." for i, m in enumerate(mask))
    out = dict(sens)
    out["mask"] = trimmed
    out["neighbours"] = list(sens.get("neighbours") or [])[:4]
    return out


def _entry_span(text: str) -> tuple[int, int] | None:
    """1-based (first, last) lines of LLVMFuzzerTestOneInput in a C/C++ file:
    from its definition to the next `}` in column 0. None if not defined."""
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if "LLVMFuzzerTestOneInput" in ln and not ln.rstrip().endswith(";"):
            for j in range(i, len(lines)):
                if lines[j].startswith("}"):
                    return i + 1, j + 1
            return i + 1, len(lines)
    return None


def _hunks(diff_text: str) -> dict:
    """path -> [(old_start, old_len)] from a unified diff."""
    out, cur = {}, None
    for ln in diff_text.splitlines():
        if ln.startswith("--- "):
            p = ln[4:].split("\t")[0].strip()
            cur = p[2:] if p.startswith(("a/", "b/")) else p
            out.setdefault(cur, [])
        elif ln.startswith("@@") and cur:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? ", ln)
            if m:
                out[cur].append((int(m.group(1)), int(m.group(2) or 1)))
    return out


def forbidden_paths(scope_paths, source_dir: Path | None = None, diff_text: str = "") -> list[str]:
    """Harness, test and build files among the paths a diff touches, and any
    hunk inside a LLVMFuzzerTestOneInput body wherever that function lives."""
    out = []
    hunks = _hunks(diff_text)
    for p in scope_paths:
        if _HARNESS_RE.search(p) or _TEST_RE.search(p) or _BUILD_RE.search(p):
            out.append(p)
            continue
        f = Path(source_dir) / p if source_dir else None
        try:
            span = _entry_span(f.read_text(errors="replace")) if f and f.is_file() else None
        except OSError:
            span = None
        if span and any(start <= span[1] and start + n - 1 >= span[0]
                        for start, n in hunks.get(p, [])):
            out.append(p)
    return out


@dataclass
class Candidate:
    path: Path
    verdict: object = None          # PatchVerdict
    problems: list = field(default_factory=list)

    @property
    def fixes(self) -> bool:
        return self.verdict is not None and self.verdict.status == "fixes" and not self.problems

    def rank(self) -> tuple:
        v = self.verdict
        return (len(v.scope.concerns()), len(v.unverified_steps), v.scope.lines,
                str(self.path))

    def as_dict(self) -> dict:
        d = self.verdict.as_dict() if self.verdict is not None else {"status": "not_run"}
        return {**d, "candidate": str(self.path), "problems": list(self.problems)}


def validate(diff: Path, povs, *, harness: str, config: Mapping, source_dir: Path,
             sensitivity: Mapping | None = None, stack_hash: str = "") -> Candidate:
    c = Candidate(Path(diff))
    text = Path(diff).read_text(errors="replace")
    if not text.strip():
        c.problems.append("empty diff")
        return c
    from cc_fuzzer_core import patch as core_patch
    scope = core_patch.scope_of(text)
    bad = forbidden_paths(scope.paths, source_dir, text)
    if bad:
        c.problems.append(f"touches the harness, tests or build: {', '.join(bad)}")
    if scope.added == 0 and scope.removed > 0:
        c.problems.append("delete-only patch")
    if c.problems:
        return c
    try:
        c.verdict = crs.check_patch({"harness_binary": str(paths.OUT / harness)}, str(diff),
                                    [str(p) for p in povs], project_root=source_dir,
                                    config=config, harness=harness,
                                    stack_hash=stack_hash if len(povs) == 1 else "",
                                    sensitivity=bounded_sensitivity(sensitivity))
    except Exception as e:  # noqa: BLE001 - a candidate we cannot check is not submittable
        c.problems.append(f"check_patch error: {type(e).__name__}: {e}")
    return c


VALIDATE_CONTEXT = "validate-context.json"


def write_validate_context(*, harness: str, povs, config: Mapping, source_dir: Path,
                           sensitivity: Mapping | None, stack_hash: str) -> Path:
    """Everything `crc-patch-validate` needs to judge a diff exactly as the
    driver does after the round (same PoVs, config, byte map and stack)."""
    p = paths.crc_dir() / VALIDATE_CONTEXT
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"harness": harness, "povs": [str(x) for x in povs],
                             "config": config, "source_dir": str(source_dir),
                             "sensitivity": sensitivity, "stack_hash": stack_hash},
                            default=str))
    return p


#: Every diff given to crc-patch-validate, by content, with its verdict
#: (`<hash>.status`) once one is reached. The driver judges these after the
#: round too, so a round stopped mid-validation (budget cap, timeout) keeps a
#: fix the agent had already made, and a "fixes" verdict ends the round early.
VALIDATE_INBOX = "validate-inbox"


def inbox_put(diff: Path) -> Path:
    data = diff.read_bytes()
    d = paths.crc_dir() / VALIDATE_INBOX
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{hashlib.sha256(data).hexdigest()[:16]}.diff"
    if not p.exists():
        p.write_bytes(data)
    else:
        os.utime(p)
    return p


def inbox_status(p: Path) -> str | None:
    try:
        return p.with_suffix(".status").read_text().strip() or None
    except OSError:
        return None


def inbox_since(t: float) -> list[Path]:
    """Diffs given to crc-patch-validate since `t` (epoch s) that may still
    qualify: verdict "fixes" or "extra_gate_failed", or none yet (the run
    was cut short). Ones it already rejected are left out."""
    d = paths.crc_dir() / VALIDATE_INBOX
    if not d.is_dir():
        return []
    out = [p for p in d.glob("*.diff") if p.stat().st_mtime >= t
           and inbox_status(p) in (None, "fixes", "extra_gate_failed")]
    return sorted(out, key=lambda p: (inbox_status(p) != "fixes", p.stat().st_mtime))


def inbox_fixed_since(t: float) -> Path | None:
    for p in inbox_since(t):
        if inbox_status(p) == "fixes":
            return p
    return None


def validate_main() -> int:
    """crc-patch-validate <diff>: the driver's own verdict on a candidate.

    Prints a one-line VERDICT first and last (so head or tail shows it) with
    the step details as JSON between. Exit 0 = fixes (submittable), 3 = only
    our neighbours gate failed, 1 = rejected, 2 = usage or no context yet."""
    import sys
    usage = ("usage: crc-patch-validate <diff>\n"
             "Judges a candidate diff exactly as the patcher will (build, every PoV before "
             "and after, tests, single-byte neighbours). Takes seconds when the build is "
             "cached. Exit 0 = fixes, 3 = only the neighbours gate failed, 1 = rejected.")
    if len(sys.argv) != 2 or sys.argv[1] in ("-h", "--help"):
        print(usage, file=sys.stderr if len(sys.argv) != 2 else sys.stdout)
        return 0 if len(sys.argv) == 2 else 2
    if not Path(sys.argv[1]).is_file():
        print(f"crc-patch-validate: no such diff: {sys.argv[1]}", file=sys.stderr)
        return 2
    ctx_path = paths.crc_dir() / VALIDATE_CONTEXT
    try:
        ctx = json.loads(ctx_path.read_text())
    except (OSError, ValueError) as e:
        print(f"no validation context at {ctx_path}: {e}", file=sys.stderr)
        return 2
    if not ctx.get("povs"):
        print("no PoVs in this run: check with crc-patch-build and crc-patch-test",
              file=sys.stderr)
        return 2
    kept = inbox_put(Path(sys.argv[1]))
    cand = validate(Path(sys.argv[1]), ctx["povs"], harness=ctx["harness"],
                    config=ctx["config"], source_dir=Path(ctx["source_dir"]),
                    sensitivity=ctx.get("sensitivity"), stack_hash=ctx.get("stack_hash") or "")
    d = cand.as_dict()
    if cand.fixes:
        rc = 0
    elif cand.verdict is not None and not cand.problems \
            and cand.verdict.status == "extra_gate_failed":
        rc = 3
    else:
        rc = 1
    kept.with_suffix(".status").write_text({0: "fixes", 3: "extra_gate_failed"}.get(rc, "rejected"))
    why = "; ".join(cand.problems) or d.get("reason") or ""
    failed = [s.get("step") for s in d.get("steps") or [] if s.get("ran") and not s.get("ok")]
    line = (f"VERDICT: {d.get('status')} (exit {rc}){' - ' + why if why else ''}"
            f"{' [failed: ' + ', '.join(failed) + ']' if failed else ''}")
    print(line)
    print(json.dumps(d, separators=(",", ":"), default=str))
    print(line)
    return rc


def choose(cands) -> Candidate | None:
    ok = [c for c in cands if c.fixes]
    return min(ok, key=Candidate.rank) if ok else None


def choose_fallback(cands) -> Candidate | None:
    """With nothing that "fixes": a candidate that passed every step CRC
    itself verifies (the PoVs stop, it builds, the tests pass) and failed
    only an extra gate of ours (neighbours). Never one that still crashes,
    fails to build or breaks the tests."""
    ok = [c for c in cands if c.verdict is not None and not c.problems
          and c.verdict.status == "extra_gate_failed"]
    return min(ok, key=Candidate.rank) if ok else None


_submit_lock = threading.Lock()


def submit_once(diff: Path, name: str = "crc-patch.diff") -> Path | None:
    """Write the one patch into /patches. None if one was already written
    (by us or anyone): CRC keeps the first file, so a second is never made."""
    with _submit_lock:
        marker = paths.crc_dir() / "patch-submitted"
        paths.PATCHES.mkdir(parents=True, exist_ok=True)
        if marker.exists() or any(paths.PATCHES.glob("*.diff")):
            logger.warning("a patch was already submitted; not writing %s", diff)
            return None
        tmp = paths.PATCHES / f".{name}.tmp"
        shutil.copyfile(diff, tmp)
        dest = paths.PATCHES / name
        marker.write_text(json.dumps({"source": str(diff), "dest": str(dest),
                                      "sha256": libcrs.sha256_file(diff)}))
        os.replace(tmp, dest)
        return dest

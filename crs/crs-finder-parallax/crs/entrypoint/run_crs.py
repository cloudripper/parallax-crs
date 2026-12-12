#!/usr/bin/env python3
"""CRS runner entrypoint (run phase).

Launched once per harness during the oss-crs run phase. Runs the fuzzing and
triage loop and budget-guarded rounds of a Claude Code node to find
vulnerabilities and submit PoVs.

Flow:
  1. Fetch boot-time evidence (diff / seeds / bug-candidates) via libCRS.
  2. Download the build (-> /out) and source (-> /src) outputs, configure
     Claude Code auth and start the PoV/seed submission watchers.
  3. Boot the cc-fuzzer + cull loop (crs/src/crc.py): campaign, cull intake,
     libFuzzer, and the promoter, which triages every candidate (libCRS
     run-pov as the oracle) and alone writes /artifacts/povs.
  4. Run budget-guarded `claude -p` rounds fed with cull's candidates; when
     the budget is gone, fuzzing and triage continue until the run ends.
  5. Submit /artifacts/povs via libCRS submit (also on SIGTERM).

Mount points (oss-crs convention):
    /out        - Built fuzzers / harness binaries
    /src        - Project source (downloaded build output)
    /work       - Scratch working directory
    /artifacts  - Persisted output artifacts (HOST_ARTIFACT_DIR)
"""

import logging
import os
import subprocess
import sys
from pathlib import Path

from langchain_core.messages import HumanMessage
from langgraph.graph import END, START, StateGraph

from libCRS.base import DataType
from libCRS.cli.main import init_crs_utils

from crs.src.claude_node import ClaudeCodeNode, ClaudeState, configure_claude_env
from crs.src import prompts
from crs.src.runtime import (
    flush_submissions,
    install_sigterm_handler,
    register_submit_dirs,
    require_supported_engine,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("run_crs")

# --- Mount points ----------------------------------------------------------
OUT_DIR = Path("/out")
SRC_DIR = Path("/src")
WORK_DIR = Path("/work")
ARTIFACT_DIR = Path("/artifacts")

POV_OUT = ARTIFACT_DIR / "povs"
DIFF_DIR = WORK_DIR / "diffs"
SEED_DIR = WORK_DIR / "seeds"
BUG_CANDIDATE_DIR = WORK_DIR / "bug-candidates"
AGENT_WORK_DIR = WORK_DIR / "agent"

LANGUAGE = os.environ.get("FUZZING_LANGUAGE", "c")
SANITIZER = os.environ.get("SANITIZER", "address")
LLM_API_URL = os.environ.get("OSS_CRS_LLM_API_URL", "")
LLM_API_KEY = (
    open(os.environ["OSS_CRS_LLM_API_KEY_FILE"]).read().strip()
    if os.environ.get("OSS_CRS_LLM_API_KEY_FILE")
    else os.environ.get("OSS_CRS_LLM_API_KEY", "")
)


def harness_name() -> str:
    if len(sys.argv) > 1 and sys.argv[1]:
        return sys.argv[1]
    name = os.environ.get("OSS_CRS_TARGET_HARNESS")
    if not name:
        sys.exit("[run_crs] no harness name (argv[1] / OSS_CRS_TARGET_HARNESS)")
    return name


def _list_files(d: Path, *, non_empty_only: bool = False) -> list[Path]:
    if not d.exists():
        return []
    files = sorted(f for f in d.rglob("*") if f.is_file() and not f.name.startswith("."))
    if not non_empty_only:
        return files
    return [f for f in files if f.read_text(errors="replace").strip()]


def fetch_inputs(crs) -> tuple[list[Path], list[Path], list[Path]]:
    """One-shot fetch of boot-time evidence from the shared FETCH_DIR."""
    for dtype, dst, label in (
        (DataType.DIFF, DIFF_DIR, "diff"),
        (DataType.SEED, SEED_DIR, "seed"),
        (DataType.BUG_CANDIDATE, BUG_CANDIDATE_DIR, "bug-candidate"),
    ):
        try:
            fetched = crs.fetch(dtype, dst)
            if fetched:
                logger.info("Fetched %d %s file(s) into %s", len(fetched), label, dst)
        except Exception as e:  # noqa: BLE001
            logger.warning("%s fetch failed: %s", label, e)

    return (
        _list_files(DIFF_DIR, non_empty_only=True),
        _list_files(SEED_DIR),
        _list_files(BUG_CANDIDATE_DIR),
    )


def setup_source(crs) -> Path | None:
    """Download the `src` build output to /src and make it a git repo."""
    subprocess.run(
        ["git", "config", "--global", "--add", "safe.directory", "*"],
        capture_output=True,
    )
    try:
        crs.download_build_output("src", SRC_DIR)
    except Exception as e:  # noqa: BLE001
        logger.error("Failed to download /src build output: %s", e)
        return None

    project_dir = SRC_DIR.resolve()
    if not (project_dir / ".git").exists():
        logger.info("Initializing git repo in %s", project_dir)
        subprocess.run(["git", "init"], cwd=project_dir, capture_output=True, timeout=60)
        subprocess.run(["git", "add", "-A"], cwd=project_dir, capture_output=True, timeout=120)
        subprocess.run(
            ["git", "-c", "user.name=crs", "-c", "user.email=crs@local",
             "commit", "-m", "initial source"],
            cwd=project_dir, capture_output=True, timeout=120,
        )
    return project_dir


def build_graph(node: ClaudeCodeNode):
    """A single-node LangGraph: START -> claude -> END."""
    g = StateGraph(ClaudeState)
    g.add_node("claude", node)
    g.add_edge(START, "claude")
    g.add_edge("claude", END)
    return g.compile()


def find_bugs(crs, harness: str, source_dir: Path,
              diffs: list[Path], seeds: list[Path], bug_candidates: list[Path]) -> bool:
    """Boot the cc-fuzzer/cull loop, then run model rounds until the budget
    is gone, then keep the fuzzer and promoter working until stopped.
    Returns True if any PoV was promoted."""
    from cc_fuzzer_crc import paths as crc_paths
    from crs.src.crc import Finder

    AGENT_WORK_DIR.mkdir(parents=True, exist_ok=True)
    target = os.environ.get("OSS_CRS_TARGET", source_dir.name)
    finder = Finder(crs=crs, harness=harness, source_dir=source_dir,
                    work_dir=AGENT_WORK_DIR, diffs=diffs, delta=bool(diffs))
    try:
        finder.boot()

        # Subagents a round can delegate reading to (CRC_SUBAGENTS=0: none)
        agents = (prompts.install_agents(source_dir, harness, work_dir=AGENT_WORK_DIR)
                  if os.environ.get("CRC_SUBAGENTS", "1") != "0" else [])

        # Standing instructions: agents write candidates, never /artifacts/povs.
        claude_md = prompts.build_claude_md(
            language=LANGUAGE, sanitizer=SANITIZER,
            source_dir=source_dir, build_dir=OUT_DIR, work_dir=AGENT_WORK_DIR,
            harness=harness, pov_dir=crc_paths.POV_CANDIDATES,
            diffs=diffs, seeds=seeds, bug_candidates=bug_candidates,
            subagents=agents,
        )
        (source_dir / "CLAUDE.md").write_text(claude_md)
        installed = prompts.install_all_skills(source_dir, harness, delta=bool(diffs))
        logger.info("Installed %d skill(s): %s", len(installed), ", ".join(installed))

        role_prompt = prompts.load_role("pov-gen", harness=harness, source_dir=source_dir)
        user_prompt = prompts.build_user_prompt(
            target=target, harness=harness, pov_dir=crc_paths.POV_CANDIDATES,
            diffs=diffs, seeds=seeds, bug_candidates=bug_candidates,
        )
        (AGENT_WORK_DIR / "agent_role.md").write_text(role_prompt)
        (AGENT_WORK_DIR / "agent_prompt.txt").write_text(user_prompt)
        (AGENT_WORK_DIR / "agent_claude_md.md").write_text(claude_md)

        try:
            finder.rounds(role_prompt, user_prompt)
        except Exception:  # noqa: BLE001 - model trouble must not cost the fuzzing time
            logger.exception("model rounds failed; the fuzzer and promoter keep working")
        finder.idle()
    finally:
        finder.finish()
    return bool(finder.promoted)


def main() -> None:
    harness = harness_name()
    # OSS-CRS currently parses supported_target but does not enforce it at run
    # time. Keep this production entrypoint aligned with the manifest.
    require_supported_engine()
    logger.info("Starting CRS: harness=%s language=%s sanitizer=%s", harness, LANGUAGE, SANITIZER)
    crs = init_crs_utils()
    install_sigterm_handler()
    exit_error: BaseException | None = None
    try:
        # 1. Fetch boot-time evidence (delta diff, seeds, bug-candidates).
        diffs, seeds, bug_candidates = fetch_inputs(crs)

        # 2. The watcher allows live submission and early-exit detection. The
        # finally block below synchronously flushes its last batch.
        POV_OUT.mkdir(parents=True, exist_ok=True)

        # 3. Persist agent logs to the host via LOG_DIR symlink.
        try:
            crs.register_log_dir(AGENT_WORK_DIR)
        except Exception as e:  # noqa: BLE001
            logger.warning("register_log_dir failed: %s", e)
            AGENT_WORK_DIR.mkdir(parents=True, exist_ok=True)

        # 4. Download build (harness binaries) and source.
        try:
            crs.download_build_output("build", OUT_DIR)
            logger.info("Downloaded build outputs to %s", OUT_DIR)
        except Exception as e:  # noqa: BLE001
            logger.error("Failed to download build outputs: %s", e)
            sys.exit(1)

        source_dir = setup_source(crs)
        if source_dir is None:
            sys.exit(1)
        logger.info("Source directory: %s", source_dir)

        # 5. Configure Claude Code auth (OAuth token > LiteLLM proxy).
        configure_claude_env(
            {"llm_api_url": LLM_API_URL, "llm_api_key": LLM_API_KEY},
            source_dir=source_dir,
        )

        # 6. Register live PoV + seed submission watchers.
        register_submit_dirs(crs, harness)

        # 7. Run the bug-finding node.
        find_bugs(crs, harness, source_dir, diffs, seeds, bug_candidates)
    except BaseException as exc:
        exit_error = exc
        raise
    finally:
        try:
            flush_submissions(crs, harness)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Final artifact submission failed: %s", exc)
            if exit_error is None:
                raise


if __name__ == "__main__":
    main()

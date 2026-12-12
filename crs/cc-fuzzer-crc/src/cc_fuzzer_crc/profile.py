"""fuzz-config.json for each node.

Everything that decides a result is here, so a rerun uses the same numbers
and every triage / patch export echoes them (`determinism`). Values a
deployment may want to tune come from the environment, read once.
"""
from __future__ import annotations

import copy
import os

from cc_fuzzer_crc import paths

FEATURES = {
    "cull_intake": True,
    "cull_feedback": True,
    # cull's engine mode (`cull query`, fixed templates only) runs the CodeQL
    # lever, so it never runs agent-written QL.
    "cull_query_engine": True,
    "advisory_lookup": False,
    "disclosure_reporting": False,
    "logic_oracles": False,
    "impact_tiering": False,
}

DETERMINISM = {"replay_attempts": 3, "replay_timeout_s": 30, "fuzzer_seed": 1337,
               "minimize_max_probes": 400, "minimize_max_rounds": 40,
               "sensitivity_max_probes": 1024}

# Advisory prices for the ledger (USD per million tokens), keyed by substrings
# of the model ids crs.yaml sets. LiteLLM's own key spend is the authority
# (budget.spent); these only keep the local guard in the right range.
PRICING = {
    "opus": {"input_per_mtok": 5.0, "output_per_mtok": 25.0},
    "sonnet": {"input_per_mtok": 3.0, "output_per_mtok": 15.0},
    "haiku": {"input_per_mtok": 1.0, "output_per_mtok": 5.0},
    "deepseek": {"input_per_mtok": 0.6, "output_per_mtok": 2.5},
    "qwen": {"input_per_mtok": 2.0, "output_per_mtok": 8.0},
    # zai-org/GLM-5.3 and z-ai/glm-5.3-flash (matched case-insensitively)
    "glm": {"input_per_mtok": 1.4, "output_per_mtok": 4.4},
    "glm-5.3-flash": {"input_per_mtok": 0.15, "output_per_mtok": 0.5},
}

CULL = {"accept_degraded": True, "import_other": False,
        "none_found_budget_floor": 0.3, "cards_top_k": 5,
        "card_max_tokens": 300, "cards_max_tokens": 2000,
        "refute_min_execs": 10000}


def _gate() -> dict:
    # No allow_commands: the gate's allow list is a substring match, so any
    # command that merely mentions an allowed name would pass. Nothing the
    # agents run needs to write a protected dir; our promote and submit code
    # writes there in-process, outside the hook.
    return {"protected_dirs": paths.protected_dirs(), "allow_commands": []}


def base(*, delta: bool) -> dict:
    cull = dict(CULL, cards_top_k=5 if delta else 10)
    return {
        "schema": "fuzz-config/v3",
        "features": dict(FEATURES),
        "determinism": dict(DETERMINISM),
        "gate": _gate(),
        "models": {"pricing": copy.deepcopy(PRICING)},
        "query": {"engines": ["semgrep", "codeql"], "codeql_db": str(paths.CODEQL_DB),
                  "codeql_engine": ("command:cull query --db {db} --template {template} "
                                    "--params {params} --max-hits {max_hits} "
                                    "--timeout {timeout} --json")},
        "cull": cull,
    }


def finder(*, delta: bool) -> dict:
    cfg = base(delta=delta)
    cfg["verification"] = {"final_step": "command:crc-run-pov-oracle",
                           "authoritative": True,
                           "timeout_s": int(os.environ.get("CRC_ORACLE_TIMEOUT_S", "180"))}
    # The debug build (ASan, -O0, full DWARF) is the replay target; it still
    # links the fuzzer driver, so replay grades weak and the oracle upgrades.
    cfg["build"] = {"verify_variant_source": "debug"}
    cfg["submission"] = {"policy": "python:cc_fuzzer_crc.policy:accept",
                         "max_variants_per_stack_hash": 2}
    return cfg


def patcher(*, delta: bool) -> dict:
    cfg = base(delta=delta)
    cfg["patch"] = {
        "build": "command:crc-patch-build {patch}",
        "pov": "command:crc-patch-pov {pov} {harness}",
        "pov_after": "command:crc-patch-pov {pov} {harness} {build}",
        "test": "command:crc-patch-test {patch}",
        "steps": {"build": "required", "test": "preferred"},
        "extra_gates": [{"name": "neighbours", "neighbours": True, "policy": "preferred"}],
        "timeout_s": int(os.environ.get("CRC_PATCH_TIMEOUT_S", "1800")),
    }
    return cfg

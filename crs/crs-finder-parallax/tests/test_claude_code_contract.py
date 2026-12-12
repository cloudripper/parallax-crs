"""Everything our code hands Claude Code is registered in claude-code.contract.json.

The contract pins the Claude Code version both images install and lists every
name we rely on in it; scripts/claude-code-contract.py checks those names
against that version's binary. These tests keep the two from drifting apart
offline: a new flag, env var or disallowed tool in the code, or a Dockerfile
pin that moved without the contract, fails here.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path

SUB = Path(__file__).resolve().parents[3]
CONTRACT = json.loads((SUB / "claude-code.contract.json").read_text())
REQ = CONTRACT["requires"]
FINDER = SUB / "crs" / "crs-finder-parallax"
PATCHER = SUB / "crs" / "crs-patcher-parallax"
LAUNCHERS = (FINDER / "crs" / "src" / "claude_node.py", PATCHER / "agents" / "claude_code.py")
DOCKERFILES = (SUB / "oss-crs" / "dockerfiles" / "runner.Dockerfile",
               PATCHER / "oss-crs" / "patcher.Dockerfile")


def _lists(path: Path):
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, (ast.List, ast.Tuple)):
            yield [e.value for e in node.elts
                   if isinstance(e, ast.Constant) and isinstance(e.value, str)]


def _claude_flags(path: Path) -> set:
    """-- strings in list literals, except argv lists of another program (git ...)."""
    out = set()
    for items in _lists(path):
        if items and not items[0].startswith("-") and items[0] != "claude":
            continue
        out |= {s for s in items if s.startswith("--")}
    return out


def test_both_images_pin_the_contract_version():
    for df in DOCKERFILES:
        pin = re.search(r"^ARG CLAUDE_CODE_CLI_VERSION=(\S+)$", df.read_text(), re.M)
        assert pin and pin.group(1) == CONTRACT["version"], f"{df.name}: {pin and pin.group(1)}"


def test_every_claude_flag_we_pass_is_in_the_contract():
    flags = set().union(*(_claude_flags(p) for p in LAUNCHERS))
    crc = (FINDER / "crs" / "src" / "crc.py").read_text()
    flags |= set(re.findall(r'extra \+?= \["(--[a-z-]+)"', crc))   # crc.py's extra args
    assert {"--settings", "--max-budget-usd", "--output-format"} <= flags   # the parse works
    assert flags <= set(REQ["flag"]), sorted(flags - set(REQ["flag"]))


def test_every_env_var_we_set_is_in_the_contract():
    names = set()
    for p in LAUNCHERS:
        src = p.read_text()
        names |= set(re.findall(r'os\.environ\["((?:CLAUDE|ANTHROPIC|IS_)[A-Z0-9_]*)"\]\s*=', src))
        names |= set(re.findall(r'os\.environ\.setdefault\("((?:CLAUDE|ANTHROPIC)[A-Z0-9_]*)"', src))
        names |= set(re.findall(r'"((?:CLAUDE|ANTHROPIC)_[A-Z0-9_]+)":', src))     # CONTEXT_ENV
    for crs_yaml in (SUB / "oss-crs" / "crs.yaml", PATCHER / "oss-crs" / "crs.yaml"):
        names |= set(re.findall(r"^\s+((?:CLAUDE|ANTHROPIC)_[A-Z0-9_]+):", crs_yaml.read_text(), re.M))
    assert {"ANTHROPIC_BASE_URL", "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE", "ANTHROPIC_MODEL"} <= names
    assert names <= set(REQ["env"]), sorted(names - set(REQ["env"]))


def test_every_tool_we_disallow_or_gate_is_in_the_contract():
    tools = set()
    crc = ast.parse((FINDER / "crs" / "src" / "crc.py").read_text())
    for node in ast.walk(crc):
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "DISALLOWED_TOOLS"
                                                for t in node.targets):
            tools |= {e.value for e in node.value.elts}
    for items in _lists(PATCHER / "agents" / "claude_code.py"):
        if "--disallowedTools" in items:
            tools |= {s for s in items if re.fullmatch(r"[A-Z][A-Za-z]+", s)}
    assert {"WebFetch", "EnterPlanMode"} <= tools
    assert tools <= set(REQ["tool"]), sorted(tools - set(REQ["tool"]))


def test_semantics_entries_name_required_things_and_a_version():
    every = {n for ns in REQ.values() for n in ns}
    for name, s in CONTRACT["semantics"].items():
        assert name in every, name
        assert re.fullmatch(r"\d+\.\d+\.\d+", s["verified"]), name


def test_every_hook_event_and_field_we_use_is_in_the_contract():
    """The hook events and output fields gatehook.settings() and hosthooks use
    are in the contract too, so a new event cannot go unchecked."""
    import re
    from cc_fuzzer_crc import gatehook, hosthooks
    hook = set(CONTRACT["requires"]["hook"])
    doc = gatehook.settings(stop_commands=["crc-sweep-gate --file x"], governor=True)
    assert set(doc["hooks"]) <= hook, set(doc["hooks"]) - hook
    src = Path(hosthooks.__file__).read_text() + Path(gatehook.__file__).read_text()
    used = set(re.findall(r'"(hookSpecificOutput|hookEventName|permissionDecision|'
                          r'permissionDecisionReason|updatedInput|additionalContext|decision|'
                          r'reason|tool_calls|stop_hook_active|session_id|prompt_id|'
                          r'tool_use_id|tool_input|tool_name|hook_event_name)"', src))
    assert used <= hook, used - hook


def test_subagent_definitions_name_only_tools_the_pinned_cli_has():
    """Agent frontmatter `tools` must exist in the pinned version's headless
    tool list: Grep and Glob, for one, are absent on Linux."""
    have = set(CONTRACT["headless_tools"][CONTRACT["version"]])
    agents = sorted((SUB / "crs" / "crs-finder-parallax" / "crs" / "agents").glob("*.md"))
    assert agents, "no subagent definitions"
    for md in agents:
        head = md.read_text().split("---", 2)[1]
        fields = dict(l.split(":", 1) for l in head.strip().splitlines() if ":" in l)
        assert fields["name"].strip() == md.stem
        if md.stem == "card-worker":
            # its model is chosen (CRC_WORKER_MODEL); the definition's model wins
            # over CLAUDE_CODE_SUBAGENT_MODEL
            assert fields["model"].strip() == "{worker_model}"
        elif md.stem == "deep-worker":
            # hard candidates run on the strong model's alias (opus)
            assert fields["model"].strip() == "opus"
        else:
            assert "model" not in fields, f"{md.name}: CLAUDE_CODE_SUBAGENT_MODEL must apply"
        tools = {t.strip() for t in fields["tools"].split(",")}
        assert tools <= have, (md.name, tools - have)
    assert "Task" in have                              # the tool that delegates to them

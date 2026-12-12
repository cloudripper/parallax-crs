# 1. Prompt engineering the PoV-generation agent

At its core the finder is a Proof-of-Vulnerability generation agent. The main
entrypoint, `run_crs`, runs a libFuzzer campaign and, beside it, rounds of a
Claude Code agent whose behavior is set by several prompt layers.

| Layer | Where it lives |
|-------|----------------|
| **System prompt** (the role) | `crs/roles/pov-gen.md` |
| **CLAUDE.md** (standing instructions) | `crs/CLAUDE.md.j2` → rendered to `<source>/CLAUDE.md` |
| **Skills** (tools, ch.2–4) | `crs/skills/<tool>/SKILL.md` → `.claude/skills/` |
| **Subagents** (ch.5) | `crs/agents/<name>.md` → `.claude/agents/` |

The split is deliberate: the **role** is the job ("craft targeted PoVs"), while
**CLAUDE.md** is the role-neutral environment, tools, and rules every agent
shares and every Task subagent inherits.

## 1. The system prompt — [`crs/roles/pov-gen.md`](../crs/roles/pov-gen.md)

The role prompt defines the agent's job. It does this by laying out a specific,
numbered workflow — find candidates, analyze reachability, craft an input,
verify it, save it, repeat — and gating the final step behind an explicit
"before saving" verification checklist the agent must satisfy.

This structure is the point. A loose instruction like "find vulnerabilities"
leaves the agent to improvise its own process; an ordered workflow plus a
checklist gives it a procedure to follow and a concrete bar to clear before it
records a result. `load_role` substitutes the `{harness}` and `{source_dir}`
placeholders and injects the result as the system prompt.

Edit this file to change *what the agent does*: reorder or add a workflow step,
or tighten the checklist.

## 2. CLAUDE.md — [`crs/CLAUDE.md.j2`](../crs/CLAUDE.md.j2)

`crs/CLAUDE.md.j2` is a Jinja template rendered per run by `build_claude_md()`
into `<source_dir>/CLAUDE.md` — the file Claude Code auto-loads from its working
directory at the start of every conversation, and which every Task subagent
inherits. Where the role prompt is the job, CLAUDE.md is the shared, role-neutral
context: the environment layout, the available tools, and the rules.

The `{{ ... }}` placeholders are filled at run time (harness, sanitizer,
paths, the delta diff and more); they carry information passed by OSS-CRS.
The rendered output is written to `<work_dir>/agent_claude_md.md` for inspection.

Anthropic's [best practices for an effective CLAUDE.md](https://code.claude.com/docs/en/best-practices#write-an-effective-claude-md)
apply directly here:

- **Keep it short.** CLAUDE.md loads every session, so for each line ask whether
  its removal would cause a mistake. A bloated file dilutes the rules that matter
  and the agent starts ignoring them.
- **Include only what the agent cannot infer from the code** — the environment
  layout and the non-obvious rules (`crc-promote-pov` is the verification step;
  seeds are not PoVs). Exclude anything it can read for itself or already knows.
- **Move sometimes-relevant knowledge into skills.** Broadly applicable rules
  belong here; per-tool instructions belong in a skill loaded on demand, which is
  exactly what the remaining chapters add.
- **Use emphasis to enforce adherence.** Bold directives such as "Use the
  deterministic tools, not hand-rolled loops" keep the agent from falling back to
  improvised scripts.
- **Treat it like code.** When the agent misbehaves, suspect the file has grown
  too long and a rule was lost; prune it and re-test by observing whether the
  behavior actually shifts.

## 3. Enhance the pov-gen agent with a fuzzing skill

**Tasks start here**

The role prompt tells the agent that a fuzzer already runs beside it and to
feed it with `crs-fuzz add-seeds`, but nothing explains how to operate the tool
or read its status. That belongs in a **skill** —
a `SKILL.md` Claude Code loads on demand. Skills are the third layer in the
table above and the pattern every remaining chapter follows.

Start by driving the tool yourself to build intuition. Boot the runner in
**idle** mode (it boots, then sleeps so you can explore; see
[selecting an entrypoint](README.md#selecting-an-entrypoint)) and shell in:

```bash
$OSS_CRS run $ARGS --fuzz-proj-path $PROJ --target-harness $H

docker ps --format '{{.Names}}' | grep main   # the runner container
docker exec -it <container> bash
```

`crs-fuzz` drives **libFuzzer** against the ASan harness from the `build`
artifact. It is one long-running fuzzer you *feed*: start once, then add seeds
while it runs. Crashes land in the candidates dir (`$CRS_POV_DIR`,
`/work/pov-candidates`); under `run_crs` the promoter triages them and submits
the real ones. In idle mode nothing else runs, so you start the fuzzer
yourself; under `run_crs` the finder has already started it.

```bash
H=<harness>
crs-fuzz start --harness $H            # launches the background fuzzer
crs-fuzz status --harness $H           # corpus size, crashes, alive?
crs-fuzz add-seeds --harness $H /work/seeds   # feed seeds (no restart)
crs-fuzz stop --harness $H
```

Note the behaviors worth capturing for the agent: `start` returns immediately
because the fuzzer runs in the background, `status` reports whether the corpus
is still growing, and `add-seeds` merges only coverage-increasing inputs into
the live corpus without restarting the fuzzer.

Now capture that knowledge as `crs/skills/crs-fuzz/SKILL.md`:

- Follow the Claude [skill format](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview).
- Keep it minimal — `name`, `description`, and a short body. The `description` is
  all the agent sees when deciding whether to load the skill, so lead with when
  to use it.

```md
---
name: crs-fuzz
description: Fuzz the harness with libFuzzer when ...
---

Write how the agent should use the crs-fuzz interface
```

## 4. Verify the agent uses it

Switch back to the real entrypoint (the default `run_crs`, which drives the
pov-gen agent) and confirm the agent used the fuzzer. The manifest sets
`CRC_ORCHESTRATE: "1"`: each round's top-level thread then only dispatches
card-worker subagents, which do the hands-on work. For the tool chapters, set
`CRC_ORCHESTRATE: "0"` in the compose `additional_env` so one agent does
everything and its round log shows every call.

```bash
$OSS_CRS run $ARGS --fuzz-proj-path $PROJ --target-harness $H

LOG_DIR=$(scripts/print-artifacts.sh --fuzz-proj-path $PROJ --target-harness $H \
  --latest | jq -r '.crs."crs-finder-parallax".log_dir')

# inspect the agent's logs (one per model round)
tail $LOG_DIR/agent/claude_round001.jsonl
grep -c "\[crs-fuzz\]" $LOG_DIR/agent/claude_round*.jsonl
```

For the full picture, read `agent_role.md` and `agent_claude_md.md` in the
same directory — the exact prompt layers the agent received this run.
If the agent checked the fuzzer and fed it seeds, the skill worked.

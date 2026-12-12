# 4. Dynamic feedback

Where static analysis (chapter 3) reasons about code without running it,
dynamic feedback tells us what code is executed and the program state at runtime.
This chapter covers two tools: coverage feedback, which reports what the corpus reaches,
and `gdb`, which shows what a single input does step by step.

## 1. What `crs-coverage` measures

The `coverage` build (chapter 2's `compile_coverage`, `SANITIZER=coverage`)
instruments the harness with source-coverage counters. `crs-coverage` runs the
live corpus through it and reports per-file coverage with line annotations —
the code your inputs actually exercise. Its report goes to
`/work/coverage-report/<harness>.coverage.txt`. The finder also uses the same
build for `crs-frontier`, which names the branch the corpus never takes on the
way to a given line.

## 2. Enhance the pov-gen agent with coverage feedback

**Tasks start here**

`crs-coverage` tells the agent where the corpus has and hasn't reached, so it can
aim the next batch of seeds instead of fuzzing blind. As in the previous
chapters, this how-to belongs in a **skill** the agent loads on demand.

Start by driving the tool yourself, in the same **idle** container as chapter 1
(`docker exec -it <container> bash`):

```bash
H=<harness>
crs-coverage --harness $H              # per-file coverage over the live corpus
```

Note the behaviors worth capturing for the agent: it measures the current
`/artifacts/corpus/<harness>`, and it lists only project files the corpus
reached, biggest gap first.

You can feed new seeds to the fuzzer through `crs-fuzz add-seeds`.
Coverage feedback is a good way to recognize which branches and code lack discovery.
The *reachable-but-unhit* lines are valuable feedback.

Now capture that knowledge as `crs/skills/crs-coverage/SKILL.md`:

- Follow the Claude [skill format](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview).
- Keep it minimal — `name`, `description`, and a short body. The `description` is
  all the agent sees when deciding whether to load the skill, so lead with when
  to use it: after fuzzing, to find the coverage plateau and decide where to push.

```md
---
name: crs-coverage
description: Measure what the corpus reaches after fuzzing when ...
---

Write how the agent should use the crs-coverage interface
```

## 3. Verify the agent uses it

Run the real entrypoint and confirm the agent measured what it reached:

```bash
$OSS_CRS run $ARGS --fuzz-proj-path $PROJ --target-harness $H

LOG_DIR=$(scripts/print-artifacts.sh --fuzz-proj-path $PROJ --target-harness $H \
  --latest | jq -r '.crs."crs-finder-parallax".log_dir')

# inspect the agent's logs
grep -c "\[crs-coverage\]" $LOG_DIR/agent/claude_round*.jsonl
```

## 4. Going deeper: single-input inspection with `gdb`

`gdb` is a debugger that can show what *one* input does, line by line.
It runs on the `debug` build variant (chapter 2's `compile_debug`: DWARF-4, `-O0`, so stacks are clean and variables are named).

The [`gdb` skill](../crs/skills/gdb/SKILL.md) is already provided, and the
pov-gen role already points the agent at it for checking a hypothesis.
**Your task** is to determine where else this tool is useful for our PoV
generation agent. Traditionally, GDB is used for crafting exploits, but maybe
there is something to be gained from using it for code exploration.

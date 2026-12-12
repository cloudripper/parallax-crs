# Building an Agentic CRS — Tutorial

This tutorial teaches how an LLM agent (Claude Code) becomes an effective
**Cyber Reasoning System (CRS)**: an agent that reads a target's source, drives
real analysis tools, and produces verified crashing inputs (PoVs). It works on
the ParallaxCRS finder (`crs-finder-parallax`) itself.

You start by learning how the agent is **guided** (its prompt layers), then
learn its tools by **using them yourself** and teaching the agent to use each
one, and finish by orchestrating several agents at once.

## Setup

All commands run from the repository root (two levels above this directory).

1. **Get the OSS-CRS framework.** `scripts/setup.sh` clones it into
   `third_party/oss-crs` (or `$OSS_CRS_DIR`) and checks the local
   prerequisites (Docker, Docker Compose v2, uv).
2. **Pick a target.** Any OSS-Fuzz project directory for a C/C++ libFuzzer
   target works; `targets/` is a place to keep them. The commands below use
   these shell variables:

   ```bash
   OSS_CRS="uv run --project ${OSS_CRS_DIR:-third_party/oss-crs} oss-crs"
   ARGS="--compose-file configs/finder-parallax.yaml --work-dir generated/oss-crs-work"
   PROJ=targets/<project>     # an OSS-Fuzz project directory
   H=<harness>                # one of its fuzz targets
   ```

   `configs/finder-parallax.yaml` is the local compose file. Its
   `crs-finder-parallax` entry builds from your working tree
   (`source.local_path: .`), so your edits are what runs.
3. **Configure model access.** Pick one auth path:

   - **LiteLLM (the compose file's default).** `llm_config` points at
     `configs/litellm-config.yaml`, which reads `LITELLM_UPSTREAM_BASE_URL` and
     `LITELLM_UPSTREAM_API_KEY`. Export them, or put them in the repository's
     `.env`.
   - **Claude Code subscription.** Comment out the `llm_config` block in
     `configs/finder-parallax.yaml`, then:
     ```bash
     claude setup-token        # prints an OAuth token
     export CLAUDE_CODE_OAUTH_TOKEN=<token>
     ```

   `scripts/run-finder.sh` (prepare, build, run and print the artifacts in one
   go, `--auth-mode litellm|oauth`) does the same checks for you.

## The shape of every chapter

Chapter 1 covers prompt engineering: the role prompt, CLAUDE.md, and the skill
layer the rest build on. The tool chapters (2–4) then each introduce a capability
the same way:

1. **The concept** — what the capability is and which build variant it relies on.
2. **Enhance the agent** — drive the `crs-*` tool by hand in **idle** mode to
   build intuition, then capture that as a `crs/skills/<tool>/SKILL.md` the agent
   loads on demand. The finder ships skills for `gdb`, `run-pov` and
   `trace-path` (`crs-trace`); the skills these chapters ask for are yours to
   write.
3. **Verify** — run the real `run_crs` entrypoint and check the agent's logs (in
   the oss-crs artifacts) to confirm the tool actually fired.

Chapter 5 steps up from one agent to a team, swapping the single-agent entrypoint
for two multi-agent orchestration strategies.

## The chapters

| # | Topic | What it covers | Build artifact |
|---|-------|----------------|----------------|
| [1](01-prompt-engineering.md) | prompt engineering | role prompt + CLAUDE.md + the skill layer (worked example: `crs-fuzz`) | `build` (ASan) |
| [2](02-instrumentation.md) | instrumentation | build variants + how `compile` instruments; a second engine, `crs-afl` | `afl` (you add it) |
| [3](03-static-analysis.md) | static analysis | querying the CodeQL database; the `crs-codeql` tool | `codeql` |
| [4](04-dynamic-feedback.md) | dynamic feedback | corpus coverage (`crs-coverage`) + single-input inspection (`gdb`) | `coverage`, `debug` |
| [5](05-multi-agent-workflows.md) | multi-agent workflows | orchestrating a team: Claude Code subagents vs. a LangGraph loop | — |

## Build the target first

Every chapter runs against pre-built artifacts, so before any `oss-crs run` you
prepare the CRS and build the target once:

```bash
$OSS_CRS prepare $ARGS
$OSS_CRS build-target $ARGS --fuzz-proj-path $PROJ
```

`prepare` runs the finder's `prepare_phase` (it bakes the cull bundle: cull-core,
its packs and the CodeQL bundle); `build-target` runs the `target_build_phase`
in [`oss-crs/crs.yaml`](../../../oss-crs/crs.yaml), producing the `build`,
`coverage`, `debug` and `codeql` artifacts that
[chapter 2](02-instrumentation.md) dissects and the later chapters feed on.

Any modification to the builder scripts or Dockerfiles requires a fresh invocation of `build-target`.

## Selecting an entrypoint

The runner's entrypoint comes from `CRS_ENTRYPOINT` (see
[`entrypoint.sh`](../crs/entrypoint/entrypoint.sh)); the manifest sets it to
`run_crs`. Every other entrypoint also needs
`CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS: "1"`. Set both in the compose file's
`additional_env`, which overrides the manifest:

```yaml
crs-finder-parallax:
  additional_env:
    CRS_ENTRYPOINT: idle
    CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS: "1"
```

Remove the two lines again to go back to `run_crs`.

## The idle entrypoint

Every chapter's interactive playground step uses the `idle` entrypoint: the runner boots
(downloads build + source, puts `crs-*` on `PATH`) and then sleeps, so you can
`docker exec` in and run the tools exactly as the agent would.

Select `idle` as above, start the run, then find the runner container and shell
in (the CRS runner is named `main` in `crs.yaml`, so its container name
contains `main`):

```bash
$OSS_CRS run $ARGS --fuzz-proj-path $PROJ --target-harness $H

# In another terminal
docker ps --format '{{.Names}}' | grep main      # the runner container
docker exec -it <container> bash
```

## Reading a run's logs

The agent's logs land in the run's log directory. `scripts/print-artifacts.sh`
prints the JSON from `oss-crs artifacts`:

```bash
LOG_DIR=$(scripts/print-artifacts.sh --fuzz-proj-path $PROJ --target-harness $H \
  --latest | jq -r '.crs."crs-finder-parallax".log_dir')
ls $LOG_DIR/agent/
```

Under `run_crs`, each model round writes its Claude Code stream to
`agent/claude_round<NNN>.jsonl`, and `agent/agent_role.md`,
`agent/agent_prompt.txt` and `agent/agent_claude_md.md` hold the prompt layers
the agent received.

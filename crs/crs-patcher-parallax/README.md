# crs-patcher-parallax

The ParallaxCRS patcher: an [OSS-CRS](https://github.com/oss-crs) bug-fixing
CRS that uses [Claude Code](https://docs.anthropic.com/en/docs/claude-code) to
patch vulnerabilities in open-source projects.

Given any boot-time subset of vulnerability evidence (POVs, bug-candidate
reports, diff files and/or seeds), the agent analyzes the inputs, edits the
source, builds and tests through libCRS, iterates, and one patch is submitted.

Its OSS-CRS manifest is `oss-crs/crs.yaml` in this directory
(`crs/crs-patcher-parallax/oss-crs/crs.yaml` from the repository root); the
local compose config is `configs/patcher-parallax.yaml` at the repository root.

## How it works

```
patcher.py (run_patcher)
  1. fetch POV / BUG_CANDIDATE / DIFF / SEED once, into /work/{povs,bug-candidates,diffs,seeds}
  2. download the `src` build output to /src (a git worktree)
  3. load agents/$CRS_AGENT, call setup() then run()
  4. a watcher submits the first stable .diff in /patches/ once, then exits
         |
         v
agents/cc_fuzzer_crc.py (the manifest's CRS_AGENT)
  - triage every POV locally on the base build, cluster them, pick a
    representative and map its load-bearing bytes
  - rounds of agents/claude_code.py, each budget-capped, writing candidate
    diffs to /work/patch-candidates/round-NN (not /patches/)
  - validate each candidate with cc-fuzzer's check_patch through libCRS:
    every POV before/after, build, tests, single-byte neighbours
  - write the best candidate that fixes to /patches/ once; otherwise feed
    the verdicts to the next round
         |
         v
agents/claude_code.py
  - write CLAUDE.md into the source tree, run `claude -p` non-interactively
  - the agent edits source and uses crc-patch-validate / libCRS
    (apply-patch-build, run-pov, apply-patch-test) through the sidecars
```

1. **`run_patcher`** (`patcher.py`) fetches the startup inputs (`POV`,
   `BUG_CANDIDATE`, `DIFF`, `SEED`) once, downloads the source, and passes the
   input directories to the agent. No inputs are fetched after startup. With
   no inputs at all it exits without running an agent.
2. **`cc_fuzzer_crc`** (set by `oss-crs/crs.yaml`) runs Claude Code in rounds
   and validates every candidate itself before anything reaches `/patches/`.
   With no POV (static mode) a candidate must build and pass the tests. When
   no candidate fixes, `CRC_PATCH_FALLBACK` submits one that failed only the
   neighbours gate.
3. **`claude_code`** (the code default) is a single Claude Code session that
   writes its final `.diff` straight to `/patches/`; the patcher submits the
   first one and does not re-verify it.
4. The patcher submits with `crs.submit(DataType.PATCH, patch_path)`. Later
   patch files or modifications are ignored.

The agent is language-agnostic: it edits source and generates diffs while the
builder sidecar compiles. The sanitizer (`address` or `undefined`) is passed
to the agent for context.

## Project structure

```
patcher.py                 # run_patcher: fetch inputs once -> agent -> submit the first patch
pyproject.toml             # package config (run_patcher entry point)
bin/
  compile_target           # target build phase: compile, submit `build` and a pruned `src`
  prune_build_artifacts    # copy a tree without objects, archives, shared libs and ELF files
agents/
  cc_fuzzer_crc.py         # validated rounds (the manifest's strategy)
  claude_code.py           # single Claude Code session (the code default)
  claude_code.md           # CLAUDE.md template with libCRS tool docs
  sections/                # CLAUDE.md section templates, filled per run
  template.py              # stub for writing a new agent
tests/                     # pytest suite
vendor/wheels/             # the cc-fuzzer-crc adapter wheel, built from crs/cc-fuzzer-crc
oss-crs/
  crs.yaml                 # manifest: phases, supported targets, every knob with its default
  example-compose.yaml     # example OSS-CRS compose file
  builder.Dockerfile       # target build phase image
  patcher.Dockerfile       # run phase image, FROM the target's base-runner
  sample-litellm-config.yaml  # LiteLLM proxy config template
```

## Prerequisites

- **[OSS-CRS](https://github.com/oss-crs/oss-crs)**: the CRS framework. The
  local scripts use the checkout at `third_party/oss-crs` (cloned by
  `scripts/setup.sh`) or `$OSS_CRS_DIR`.

Builder and runner sidecars are injected by the framework; there is no
separate builder setup and no prepare phase (the run image builds FROM the
target's base-runner).

## Quick start

From the repository root:

```bash
scripts/setup.sh
scripts/run-patcher.sh --fuzz-proj-path /path/to/oss-fuzz/projects/<project> \
                       --target-harness <harness> --pov <file>
```

`scripts/run-patcher.sh` runs `oss-crs prepare`, `build-target`, `run` and
`artifacts` with `configs/patcher-parallax.yaml`; `--help` lists the evidence
and other options. The default auth mode is LiteLLM (`LITELLM_UPSTREAM_BASE_URL`
and `LITELLM_UPSTREAM_API_KEY` in the repository root's `.env`);
`--auth-mode oauth` uses `CLAUDE_CODE_OAUTH_TOKEN`.

To write your own compose file, start from `oss-crs/example-compose.yaml`:

```yaml
crs-patcher-parallax:
  source:
    local_path: /path/to/parallax-crs/crs/crs-patcher-parallax
  cpuset: "2-7"
  memory: "16G"
  llm_budget: 10
  additional_env:
    ANTHROPIC_MODEL: claude-opus-4-8
```

## Configuration

Every knob is an environment variable. `oss-crs/crs.yaml` documents each one
with its default; a compose file's `additional_env` overrides it. The main ones:

| Environment variable | Code default | Description |
|---|---|---|
| `CRS_AGENT` | `claude_code` | Agent module (`agents/<name>.py`); `oss-crs/crs.yaml` sets `cc_fuzzer_crc` |
| `ANTHROPIC_MODEL` | unset | Primary model |
| `CLAUDE_CODE_SUBAGENT_MODEL` | unset | Model for Claude Code subagents |
| `ANTHROPIC_DEFAULT_OPUS_MODEL`, `..._SONNET_MODEL`, `..._HAIKU_MODEL`, `..._FABLE_MODEL` | unset | Models behind Claude Code's aliases |
| `CLAUDE_CODE_OAUTH_TOKEN` | unset | When set, Claude Code uses OAuth instead of the framework's LiteLLM proxy |
| `AGENT_TIMEOUT` | `0` (no limit) | Session timeout in seconds, `claude_code` agent only |
| `CRC_PATCH_CAP_USD` | `50` | Total model budget for the rounds, USD |
| `CRC_RESERVE` | `0.12` | Share of the cap held back |
| `CRC_PATCH_ROUND_USD` | `12` | Spend cap for one round, USD |
| `CRC_PATCH_ROUNDS` | `6` | Most rounds that reach a model |
| `CRC_PATCH_ROUND_TIMEOUT_S` | `2700` | Time limit for one round |
| `CRC_PATCH_DEADLINE_S` | `6600` | Planning deadline from container start |
| `CRC_PATCH_VALIDATE_RESERVE_S` | `1200` | Time kept back to validate a round's candidates |
| `CRC_MAX_POLICY_REFUSALS` | `3` | Usage-policy refusals in a row that end the rounds |
| `CRC_PATCH_FALLBACK` | `1` | `0`: submit nothing when no candidate fixes |
| `CRC_PATCH_SOURCE_FRAMES` | `2` | Crash frames shown with source excerpts in the prompt |
| `CRC_PRUNE_SRC` | `1` | `0`: submit `src` with its build artifacts |

The `CRC_*` knobs above apply to `cc_fuzzer_crc`. `oss-crs/crs.yaml` also
covers the validation, stream-fix and path knobs read by the cc-fuzzer-crc
adapter, and the Claude Code settings the CRS sets when they are unset
(`CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS=6000`,
`CLAUDE_AUTOCOMPACT_PCT_OVERRIDE=50`, `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1`).
The models the manifest uses are listed under its `required_llms`. The Claude
Code version is the `patcher.Dockerfile` build ARG `CLAUDE_CODE_CLI_VERSION`,
pinned to `claude-code.contract.json` at the repository root.

## Runtime behavior

- **Execution**: `claude -p --verbose --dangerously-skip-permissions
  --disallowedTools ... --output-format stream-json --append-system-prompt <rules>`
  (non-interactive, full permissions; plan mode, web and scheduling tools
  disallowed). `cc_fuzzer_crc` adds `--settings` (its gate hook) and a
  per-round `--max-budget-usd` when the CLI can price the model.
- **Instruction file**: `CLAUDE.md`, generated per run in the source tree and
  kept out of patches by a global gitignore.
- **LiteLLM proxy**: the framework provides `OSS_CRS_LLM_API_URL` and
  `OSS_CRS_LLM_API_KEY` (or `OSS_CRS_LLM_API_KEY_FILE`); the agent maps them to
  `ANTHROPIC_BASE_URL` (a trailing `/v1` removed) and `ANTHROPIC_AUTH_TOKEN`.
  With the cc-fuzzer-crc adapter installed, the base URL goes through its
  stream-fix proxy (`CRC_STREAM_FIX`).

Debug artifacts (both directories are registered with `register-log-dir`):
- Claude Code home: `/root/.claude`
- Agent work dir: `/work/agent`, with `claude_stdout.log` / `claude_stderr.log`
  (`claude_code`) or `roundNN_stdout.log` / `roundNN_stderr.log` and a
  `crc-report-*` bundle (`cc_fuzzer_crc`)

## Patch submission

In `cc_fuzzer_crc` mode a candidate is submitted only once it fixes: every
provided POV crashes before and none after, the build and the tests pass, and
single-byte variants of the POV at its load-bearing bytes do not reproduce the
bug. Patches that edit the fuzz harness, tests or build files, or only delete
code, are rejected.

In `claude_code` mode the agent is instructed to satisfy these criteria before
writing a patch, and the patcher trusts it:

1. **Builds**: compiles successfully
2. **POVs don't crash**: all provided POV variants pass (if POVs were provided)
3. **Tests pass**: the project test suite passes (or is skipped if none exists)
4. **Semantically correct**: fixes the root cause with a minimal patch

In both modes the first `.diff` written to `/patches/` is submitted and the
patcher exits. Submitted patches cannot be edited or resubmitted.

## Adding a new agent

1. Copy `agents/template.py` to `agents/my_agent.py`.
2. Implement `setup()` and `run()`.
3. Set `CRS_AGENT=my_agent`.

The agent receives:
- **setup(source_dir, config)** config keys:
  - `llm_api_url`: LiteLLM base URL (may be empty)
  - `llm_api_key`: LiteLLM key (may be empty)
  - `claude_home`: path for Claude Code state/logs
- **run(...)** arguments:
  - **source_dir**: clean git repo of the target project
  - **pov_dir**: boot-time POV input directory (may be empty)
  - **bug_candidate_dir**: boot-time bug-candidate directory (may be empty)
  - **diff_dir**: boot-time diff directory (may be empty)
  - **seed_dir**: boot-time seed directory (may be empty)
  - **harness**: harness name for `run-pov`
  - **patches_dir**: write exactly one final `.diff` here
  - **work_dir**: scratch space
  - **language** (optional keyword): target language (c, c++, jvm)
  - **sanitizer** (optional keyword): sanitizer type (`address` or `undefined`)

All inputs are boot-time only: the patcher fetches them once and passes
directory paths; no new POVs, bug-candidates, diff files or seeds appear during
the run.

The agent has three libCRS commands, served by the framework's builder and
runner sidecars:
- `libCRS apply-patch-build <patch.diff> <response_dir>`: build a patch
- `libCRS run-pov <pov> <response_dir> --harness <h> [--rebuild-id <id>]`: test against a POV (omit `--rebuild-id` for the base build)
- `libCRS apply-patch-test <patch.diff> <response_dir>`: run the project's test suite

Each `response_dir` holds `stdout.log`, `stderr.log` and `retcode`.

## Tests

```bash
cd crs/crs-patcher-parallax
uv run --with pytest \
    --with "cc-fuzzer-core @ git+https://github.com/cloudripper/cc-fuzzer@v1.0.0" \
    --with ../cc-fuzzer-crc pytest -q tests
```

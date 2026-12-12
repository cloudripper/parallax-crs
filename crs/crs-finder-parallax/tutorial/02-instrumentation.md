# 2. Instrumentation

Many tools the agent uses need the target compiled a particular way.
The `build-target` phase compiles the same source several times over, each variant instrumented
for a different analysis. Chapter 1's `crs-fuzz` ran against the default `compile`;
this chapter adds the `afl` variant as the second fuzzing engine.

The finder's manifest builds four variants. The fifth, `afl`, is the exercise:
its builder, Dockerfile and tool exist in the tree but are not wired in.

| Build variant | Builder | Instrumentation |
|---------------|---------|-----------------|
| `build` | `builder/compile_target` | libFuzzer + the run's sanitizer |
| `afl` | `builder/build_afl` | AFL++ edge coverage + ASan (this chapter; not built by default) |
| `coverage` | `builder/compile_coverage` | source-coverage counters |
| `codeql` | `builder/compile_codeql` | a CodeQL database (and cull's static candidates) |
| `debug` | `builder/compile_debug` | DWARF debug info for `gdb` |

Each variant is one step of `target_build_phase` in
[`oss-crs/crs.yaml`](../../../oss-crs/crs.yaml), built from a Dockerfile in
[`oss-crs/dockerfiles/`](../../../oss-crs/dockerfiles/) whose `CMD` is the builder
script.

## 1. How a build variant is produced — [`builder/`](../builder)

OSS-Fuzz ships a `compile` wrapper that runs the project's own `build.sh`
against the standard `$CC` / `$CXX` / `$CFLAGS` / `$CXXFLAGS`, then dispatches on
two environment variables: `SANITIZER` (which sanitizer to compile in) and
`FUZZING_ENGINE` (which it uses to source `compile_${FUZZING_ENGINE}`). Changing
either changes what the compiler emits.

Each script in `builder/` may override compiler flags and call `compile`:

- [`compile_target`](../builder/compile_target) takes the defaults — libFuzzer
  and ASan — and produces the `build` artifact from chapter 1.
- [`build_afl`](../builder/build_afl) **is your task to figure out**. As
  shipped it is a placeholder that submits a dummy `afl` output.
- [`compile_coverage`](../builder/compile_coverage) sets `SANITIZER=coverage`.
- [`compile_debug`](../builder/compile_debug) overrides `$CFLAGS` / `$CXXFLAGS`
  directly — `-O0 -g3 -gdwarf-4 -fno-omit-frame-pointer -fno-inline` — so `gdb` gets full DWARF debug
  info and an un-optimized binary to step through.

(See OSS-Fuzz's [`compile`](https://github.com/google/oss-fuzz/blob/master/infra/base-images/base-builder/compile)
and [`compile_afl`](https://github.com/google/oss-fuzz/blob/master/infra/base-images/base-builder/compile_afl)
for how the engine selection overrides the compiler.)

Sometimes setting the environment variables isn't enough.
[`compile_codeql`](../builder/compile_codeql), for instance, doesn't run
`compile` directly — it runs `codeql database create` and hands `compile` to it
as the `--command` to trace.

## 2. What the `afl` variant instruments

`compile_afl` replaces `$CC` / `$CXX` with AFL++'s `afl-clang-fast` / `afl-clang-fast++` wrappers. 
These run an LLVM compiler pass that injects, 
at every edge in the control-flow graph, a few instructions that
record the branch taken into a shared-memory coverage bitmap. 
After each input, `afl-fuzz` reads that bitmap to decide whether the run reached new code: its coverage feedback mechanism. 

The result is submitted under the `afl` build key, which the runner downloads for the second fuzzing engine below.

## 3. Wire the `afl` variant in

**Tasks start here**

Four pieces are already in the tree:
[`builder/build_afl`](../builder/build_afl),
[`oss-crs/dockerfiles/afl-builder.Dockerfile`](../../../oss-crs/dockerfiles/afl-builder.Dockerfile),
the `crs-afl` tool, [`crs/tools/afl.py`](../crs/tools/afl.py), and its
`afl` build variant. To use them:

1. Implement `build_afl`: set `FUZZING_ENGINE=afl`, call `compile`, and submit
   `$OUT` under the `afl` key.
2. Add an `afl-build` step to `target_build_phase` in `oss-crs/crs.yaml`, with
   `dockerfile: oss-crs/dockerfiles/afl-builder.Dockerfile` and `outputs: [afl]`.
3. Install the command: add `crs-afl = "crs.tools.afl:main"` to
   `[project.scripts]` in [`pyproject.toml`](../pyproject.toml).
4. Re-run `build-target`.

`crs-afl` finds the build without `--build-dir`: the `afl` entry in
`BUILD_VARIANTS` ([`crs/tools/common.py`](../crs/tools/common.py)) downloads
it to `/work/afl-build`.

## 4. Enhance the pov-gen agent with a second fuzzing engine

`crs-afl` runs **AFL++** against the `afl`-instrumented harness. 
A different mutation engine on the same target finds inputs libFuzzer's mutator misses.
Similar to chapter 1, you will create a **skill** for AFL that the agent loads on demand.

Start by driving the tool yourself, in the same **idle** container as chapter 1
(`docker exec -it <container> bash`):

```bash
H=<harness>
crs-afl start --harness $H             # launches AFL++ instances in the background
crs-afl status --harness $H            # instances alive, queue/corpus, crashes
crs-afl add-seeds --harness $H /work/seeds
crs-afl stop --harness $H
```

Note the behaviors worth capturing for the agent: `crs-afl` runs one AFL++
instance per core on the second half of the cpuset (`crs-fuzz` uses every
core, so the engines share that half), crashes are copied into the same
candidates dir as `crs-fuzz`'s, and `crs-afl status` folds AFL's queue into the
one shared corpus, so both engines grow it.

Under `run_crs` the finder starts the libFuzzer campaign itself; the agent
would start `crs-afl` beside it.

Now capture that knowledge as `crs/skills/crs-afl/SKILL.md`:

- Follow the Claude [skill format](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview).
- Keep it minimal — `name`, `description`, and a short body. The `description` is
  all the agent sees when deciding whether to load the skill, so lead with when
  to use it: a second engine to run *with* `crs-fuzz`, not instead of it.

```md
---
name: crs-afl
description: Fuzz the harness with AFL++ alongside crs-fuzz when ...
---

Write how the agent should use the crs-afl interface
```

## 5. Verify the agent uses it

Run the real entrypoint and confirm AFL++ fired:

```bash
$OSS_CRS run $ARGS --fuzz-proj-path $PROJ --target-harness $H

LOG_DIR=$(scripts/print-artifacts.sh --fuzz-proj-path $PROJ --target-harness $H \
  --latest | jq -r '.crs."crs-finder-parallax".log_dir')

# inspect the agent's logs
grep -c "\[crs-afl\]" $LOG_DIR/agent/claude_round*.jsonl
```

You want to see the agent start AFL++ beside the running libFuzzer campaign and
feed seeds to both engines. 
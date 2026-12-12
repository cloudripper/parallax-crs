# crs-finder-parallax

The ParallaxCRS bug finder: an OSS-CRS bug-finding CRS for C/C++
address- and undefined-sanitized libFuzzer targets. It runs a libFuzzer
campaign and Claude Code agent rounds fed with cull-core's ranked bug
candidates, and submits verified crashing inputs (PoVs) through OSS-CRS.

This directory is derived from Team Atlanta's `crs-bug-finding-template`. The
supported production entrypoint is `run_crs`. The tutorial and probe
entrypoints need `CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS=1`.

To run it locally, see `scripts/run-finder.sh` and `configs/finder-parallax.yaml`
at the repository root. Every configuration knob is documented in
[`oss-crs/crs.yaml`](../../oss-crs/crs.yaml); cull-core's settings are in
[`docs/cull.md`](../../docs/cull.md).

## Layout

- **`builder/`**: build-phase scripts, each producing one build variant of the
  target via OSS-Fuzz `compile`.
- **[`../../oss-crs/`](../../oss-crs/)** (at the repository root, where OSS-CRS
  looks when it clones this repository): the finder's oss-crs manifest
  (`crs.yaml`, `build.hcl`, `dockerfiles/`, `example-compose.yaml`). The build
  context is the repository root.
- **`tutorial/`**: a 5-chapter hands-on tutorial on how an agentic CRS like
  this one is built: prompt layers, build variants, static analysis, dynamic
  feedback and multi-agent orchestration.
- **`crs/`**: the CRS implementation. `CLAUDE.md.j2` is the agent's
  standing-instructions template. Its subdirectories:
  - **`crs/entrypoint/`**: the run-phase entrypoints plus the `entrypoint.sh`
    multiplexer. `run_crs` is the production path; the others are for the
    tutorial and for debugging.
  - **`crs/src/`**: runtime and prompt plumbing (`runtime.py`, `prompts.py`,
    `claude_node.py`) and `crc.py`, which drives the cc-fuzzer campaign, the
    cull scan and the model rounds.
  - **`crs/tools/`**: the `crs-fuzz`, `crs-codeql`, `crs-coverage`,
    `crs-trace` and `crs-frontier` helpers. `afl.py` (an AFL++ helper) is
    not installed; tutorial chapter 2 covers wiring it in.
  - **`crs/skills/`**: Claude Code skill docs.
  - **`crs/roles/`**: entrypoint role/system prompts.
  - **`crs/agents/`**: Task-tool subagent definitions.
- **`tests/`**: the finder's unit tests.

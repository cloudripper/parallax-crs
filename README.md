# ParallaxCRS

ParallaxCRS is a cyber reasoning system for OSS-Fuzz targets (C/C++; the
patcher also accepts JVM targets) that runs under [OSS-CRS](https://github.com/ossf/oss-crs). It has two parts:

- **Finder** (`crs-finder-parallax`, bug-finding). It combines libFuzzer
  campaigns, static candidates ranked by
  [cull-core](https://github.com/cloudripper/cull) from a CodeQL
  database, and Claude Code agent rounds that work through those candidates.
  Crashes are triaged, minimized and checked with libCRS before a PoV is
  submitted.
- **Patcher** (`crs-patcher-parallax`, bug-fixing). Claude Code proposes
  patches for the PoVs, bug candidates or diff it is given, and each
  candidate is validated through libCRS (PoV, build, tests, and a
  neighbouring-inputs check) before one is submitted.

Both build on [cc-fuzzer-core](https://github.com/cloudripper/cc-fuzzer)
through the `cc-fuzzer-crc` adapter in this repository.

## Layout

| Path | What it is |
|------|------------|
| `oss-crs/` | The finder's OSS-CRS manifest: `crs.yaml` (every knob documented), `build.hcl` (prepare phase), `dockerfiles/`, an example compose file. OSS-CRS reads it here when it clones this repository. |
| `crs/crs-finder-parallax/` | The finder: entrypoints, tools, agent prompts, build scripts, tests. |
| `crs/crs-patcher-parallax/` | The patcher, with its own manifest in `oss-crs/`. |
| `crs/cc-fuzzer-crc/` | The adapter between cc-fuzzer-core, cull-core, libCRS and Claude Code (hooks, triage, promotion, patch selection). |
| `cull/` | `cull.lock`, the pinned cull-core packs the prepare phase fetches. |
| `configs/` | Local compose files for the scripts, and a LiteLLM config. |
| `scripts/` | Local run, setup and maintenance scripts. |
| `registry/parallax.yaml` | The finder's OSS-CRS registry entry. |
| `docs/` | `cull.md`: passing settings and credentials into cull from OSS-CRS. |
| `claude-code.contract.json` | The pinned Claude Code version and every name the code relies on in it. |

## Running locally

```sh
scripts/setup.sh                      # clones OSS-CRS into third_party/oss-crs, checks prerequisites
scripts/run-finder.sh --fuzz-proj-path /path/to/oss-fuzz/projects/<project> \
                      --target-harness <harness>
scripts/run-patcher.sh --fuzz-proj-path /path/to/oss-fuzz/projects/<project> \
                       --target-harness <harness> --pov <file>
```

Each script runs `oss-crs prepare`, `build-target`, `run` and `artifacts`
with `configs/finder-parallax.yaml` or `configs/patcher-parallax.yaml`.
`--help` lists the options. The default auth mode is LiteLLM: set
`LITELLM_UPSTREAM_BASE_URL` and `LITELLM_UPSTREAM_API_KEY` in a `.env` at the
repository root. `--auth-mode oauth` uses `CLAUDE_CODE_OAUTH_TOKEN` instead.
The scripts read only these names, and the cull credentials described in
[docs/cull.md](docs/cull.md), from `.env`.

## Dependencies

Every external dependency is pinned to a release tag or version; nothing
third-party is vendored.

| Dependency | Pin | Where |
|------------|-----|-------|
| cc-fuzzer-core 1.0.0 | `git+https://github.com/cloudripper/cc-fuzzer@v1.0.0` | `CC_FUZZER_PIP` in `oss-crs/dockerfiles/runner.Dockerfile` and `crs/crs-patcher-parallax/oss-crs/patcher.Dockerfile` |
| cull-core 1.0.0 | `git+https://github.com/cloudripper/cull@v1.0.0` | `CULL_CORE_PIP` in `oss-crs/dockerfiles/cull-bundle.Dockerfile`; its packs in `cull/cull.lock` |
| CodeQL bundle | `v2.25.6` | `CODEQL_BUNDLE_VERSION` in `cull-bundle.Dockerfile` |
| Claude Code CLI | `2.1.285` | `CLAUDE_CODE_CLI_VERSION` in both run images; `claude-code.contract.json` |

The finder's runner installs the `cc-fuzzer-crc` adapter from
`crs/cc-fuzzer-crc`. The patcher's image cannot read that directory (its build
context is `crs/crs-patcher-parallax`), so it installs a wheel built from the
same source by `scripts/vendor-wheels.sh` and committed in
`crs/crs-patcher-parallax/vendor/wheels/`; a test fails if the two differ.

## Tests

```sh
CCF="cc-fuzzer-core @ git+https://github.com/cloudripper/cc-fuzzer@v1.0.0"
(cd crs/crs-finder-parallax && uv run --with pytest --with "$CCF" --with ../cc-fuzzer-crc pytest -q tests)
(cd crs/cc-fuzzer-crc && uv run --no-project --with pytest --with "$CCF" --with . pytest -q tests)
(cd crs/crs-patcher-parallax && uv run --with pytest --with "$CCF" --with ../cc-fuzzer-crc pytest -q tests)
```

## Configuration

Every setting is an environment variable, documented with its default in
`oss-crs/crs.yaml` (finder) and `crs/crs-patcher-parallax/oss-crs/crs.yaml`
(patcher). To override one, set it in the compose file's `additional_env`.
cull-core's settings and credentials are covered in [docs/cull.md](docs/cull.md).

## License

MIT: see [`LICENSE`](LICENSE). The finder, patcher and adapter each declare
it in their `pyproject.toml`; `crs/crs-patcher-parallax/LICENSE` is the same
text. Parts of the finder and patcher derive from Georgia Tech SSLab's
OSS-CRS CRS templates, whose copyright notice the license keeps.

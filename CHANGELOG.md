# Changelog

## 1.0.0

First public release.

### Finder (`crs-finder-parallax`)

- An OSS-CRS bug-finding CRS for C/C++ libFuzzer targets (address and
  undefined sanitizers, full and delta mode). Its manifest is
  `oss-crs/crs.yaml` at the repository root, so OSS-CRS can clone the
  repository by url and ref (`registry/parallax.yaml`).
- Four target builds: the fuzzing build, an llvm-cov coverage build, a
  `-O0 -g3` debug build, and a CodeQL build that also ranks bug candidates
  with cull-core.
- Run phase: a libFuzzer campaign plus Claude Code agent rounds driven by
  cull-core's ranked cards. Each round's top-level thread orchestrates
  card-worker subagents. A cheaper model scores the head of the card queue
  first, and delta mode adds a checklist of changed sinks. Stop rules, a
  reading governor and harness-scope gates bound the rounds.
- Every crash is replayed, minimized and checked with libCRS run-pov before
  the promoter submits a PoV. CRC_SITE_MAX bounds the PoVs per crash site,
  and CRC_ACCEPT_HANGS / CRC_ACCEPT_OOMS decide when confirmed hangs and OOMs
  are submitted.

### Patcher (`crs-patcher-parallax`)

- An OSS-CRS bug-fixing CRS. Claude Code proposes candidate patches in
  rounds, and cc-fuzzer-core's check_patch validates each one through libCRS
  (PoV, build, tests, neighbouring inputs) before one is submitted.

### Dependencies

- cc-fuzzer-core 1.0.0 from `git+https://github.com/cloudripper/cc-fuzzer@v1.0.0`
  in the finder's runner and the patcher. The finder installs the
  `cc-fuzzer-crc` adapter from source; the patcher, whose build context
  cannot reach it, from a wheel built from that source. Nothing third-party
  is vendored.

### cull-core integration

- cull-core 1.0.0 is installed from
  `git+https://github.com/cloudripper/cull@v1.0.0`. `cull/cull.lock` pins its
  default packs against CodeQL 2.25.6.
- Prepare phase: `oss-crs/build.hcl` builds the cull bundle
  (`oss-crs/dockerfiles/cull-bundle.Dockerfile`) with
  `cull fetch --home /opt/cull --lock cull/cull.lock --locked --strict`. The
  codeql builder and the runner copy the home and install cull-core offline,
  so cull fetches nothing after prepare.
- Every scan runs `cull check --offline --strict`, logs `cull version --json`
  and runs `cull scan --offline`. A missing pack, plugin or dependency fails
  loudly.
- CULL_PACKS, CULL_FRONTENDS and CULL_CONFIG pass from the compose file's
  `additional_env` to cull unchanged. CULL_GITHUB_TOKEN, CULL_REGISTRIES_AUTH
  and CULL_NETRC come from the host `.env` only and reach `cull fetch` as
  BuildKit secrets, handed over as files. See `docs/cull.md`.

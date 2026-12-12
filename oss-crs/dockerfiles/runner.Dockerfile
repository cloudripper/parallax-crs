# =============================================================================
# ParallaxCRS finder: the runner module (run phase)
# =============================================================================
# Builds FROM the framework-provided base_runner_image so the runtime OS
# matches the target's builder: harness binaries executed in the runner
# (crs-fuzz / crs-coverage, and gdb on the debug build) load under a matching
# glibc/ABI instead of failing with `GLIBC_2.xx not found`. CodeQL and
# cull-core's home come from the cull bundle (prepare phase); everything
# else is installed here.
# =============================================================================

# Injected by `oss-crs run` from the target's base_os_version; the default keeps
# the Dockerfile buildable standalone.
ARG base_runner_image=gcr.io/oss-fuzz-base/base-runner:latest

# cull-core's home (/opt/cull, `cull fetch --locked --strict`), the CodeQL
# bundle and the precompiled queries come from the cull bundle
# (oss-crs/build.hcl), which the codeql builder copies too.
ARG crs_version=dev
FROM parallax-crs-cull-bundle:${crs_version} AS cull-bundle

FROM ${base_runner_image}

# Declared by the framework template (unused here, but avoids build-arg warnings).
ARG crs_version

ENV DEBIAN_FRONTEND=noninteractive
# Some base-runner OSes mark system Python as externally managed (PEP 668);
# we pip-install our package system-wide, so opt out globally.
ENV PIP_BREAK_SYSTEM_PACKAGES=1

# System + analysis tooling for the runner helpers (crs/tools) + the agent:
#   gdb                  - C/C++ crash debugging. The agent runs gdb directly as a
#                          subprocess (no wrapper; see the `gdb` skill).
#   llvm-18              - C/C++ coverage (crs-coverage probes llvm-cov/profdata
#                          versions); best-effort, the base-runner's bundled llvm
#                          is used first so this is only a fallback.
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates gnupg git rsync unzip \
        python3 python3-pip python3-venv \
        gdb \
    && { apt-get install -y --no-install-recommends xxd \
         || apt-get install -y --no-install-recommends vim-common; } \
    && { apt-get install -y --no-install-recommends llvm-18 \
         || echo "WARN: llvm-18 unavailable on this base OS (coverage may degrade)"; } \
    && rm -rf /var/lib/apt/lists/*

# Node.js + Claude Code CLI (pinned: .claude.json schema changes across versions)
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
ARG CLAUDE_CODE_CLI_VERSION=2.1.285
RUN npm install -g --include=optional @anthropic-ai/claude-code@${CLAUDE_CODE_CLI_VERSION} \
    && cd /usr/lib/node_modules/@anthropic-ai/claude-code \
    && (ls node_modules/@anthropic-ai/claude-code-linux-x64 >/dev/null 2>&1 \
        || npm install --no-save @anthropic-ai/claude-code-linux-x64@${CLAUDE_CODE_CLI_VERSION}) \
    && node install.cjs \
    && claude --version

# CodeQL CLI bundle (CLI + extractors + precompiled standard query packs) so the
# agent's crs-codeql tool can run queries against the codeql/db build output,
# with cull-core's home for the offline run-time scan the finder falls back to
# when the build left no SARIF. Same bundle and home as the codeql-build phase.
COPY --from=cull-bundle /opt/codeql /opt/codeql
COPY --from=cull-bundle /root/.codeql /root/.codeql
COPY --from=cull-bundle /opt/cull /opt/cull
RUN /opt/codeql/codeql --version
ENV PATH="/opt/codeql:${PATH}"

# Identity for any git operations the agent performs
RUN git config --global user.email "crs@oss-crs.dev" \
    && git config --global user.name "OSS-CRS Bug Finder" \
    && git config --global --add safe.directory '*'

# libCRS (CLI + importable Python package)
COPY --from=libcrs . /libCRS
RUN /libCRS/install.sh \
    && python3 -c "from libCRS.base import DataType; print('libCRS OK')"

# cc-fuzzer-core 1.0.0 from its public source (github.com/cloudripper/cc-fuzzer),
# at its v1.0.0 release tag. The same pin is in crs/crs-patcher-parallax/oss-crs/patcher.Dockerfile.
ARG CC_FUZZER_PIP="cc-fuzzer-core @ git+https://github.com/cloudripper/cc-fuzzer@v1.0.0"
RUN pip3 install --no-cache-dir "$CC_FUZZER_PIP" && cc-fuzzer --version
# The cc-fuzzer-crc adapter, from this repository's source (crs/cc-fuzzer-crc).
# Its console scripts (crc-promote-pov, crc-known-bugs, crc-run-pov-oracle,
# crc-gate-hook, ...) land on PATH.
COPY crs/cc-fuzzer-crc/ /opt/cc-fuzzer-crc/
RUN pip3 install --no-cache-dir /opt/cc-fuzzer-crc \
    && command -v crc-promote-pov crc-known-bugs crc-run-pov-oracle crc-gate-hook
# cull-core installs from the bundle's wheelhouse with --no-index: no network
# access for cull after prepare. A failed install, or a home an offline scan could not use,
# fails this image.
COPY --from=cull-bundle /opt/cull-wheelhouse /tmp/cull-wheelhouse
RUN pip3 install --no-cache-dir --no-index --find-links /tmp/cull-wheelhouse cull-core \
    && rm -rf /tmp/cull-wheelhouse \
    && cull version --json
ENV CULL_CODEQL_HOME=/opt/codeql \
    CULL_HOME=/opt/cull
RUN cull check --offline --strict
# The finder package (crs-finder-parallax: entrypoints, tools, deps). The
# run-phase entrypoints live in crs/entrypoint/; its entrypoint.sh multiplexer
# picks one at run time.
COPY crs/crs-finder-parallax/pyproject.toml /opt/crs-finder-claude-code/pyproject.toml
COPY crs/crs-finder-parallax/crs/ /opt/crs-finder-claude-code/crs/
RUN pip3 install /opt/crs-finder-claude-code \
    && chmod +x /opt/crs-finder-claude-code/crs/entrypoint/entrypoint.sh

# The entrypoint multiplexer defaults to the production entrypoint, `run_crs`.
# The tutorial and probe entrypoints need CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS=1.
ENTRYPOINT ["bash", "/opt/crs-finder-claude-code/crs/entrypoint/entrypoint.sh"]

# syntax=docker/dockerfile:1.7
# =============================================================================
# ParallaxCRS finder: the cull bundle (oss-crs prepare phase, oss-crs/build.hcl)
# =============================================================================
# The only image that reaches the network for cull. It holds:
#   /opt/cull            cull-core's home from `cull fetch --locked --strict`:
#                        packs, front-end plugins, pack dependencies, the
#                        compile cache and its own cull.lock. It is relocatable,
#                        and the codeql builder and the runner copy it as is.
#   /opt/cull-wheelhouse cull-core 1.0.0 and its dependencies as wheels, so the
#                        images that copy the home install cull without the
#                        network. Built here from the public source; nothing
#                        about cull is vendored in this repository.
#   /opt/codeql          the CodeQL bundle. cull does not ship CodeQL, and fetch
#                        needs it to install pack dependencies.
#   /root/.codeql        crs-trace's precompiled questions (not cull's).
#
# The cull contract (settings, the home, the lock, exit codes) is cull-core's;
# see docs/cull.md. This file only passes the settings through.
# =============================================================================

ARG codeql_fetch_image=ghcr.io/aixcc-finals/base-runner:v1.3.0
FROM ${codeql_fetch_image}

ARG CODEQL_BUNDLE_VERSION=v2.25.6
RUN curl -fsSL \
      "https://github.com/github/codeql-action/releases/download/codeql-bundle-${CODEQL_BUNDLE_VERSION}/codeql-bundle-linux64.tar.gz" \
      | tar -xz -C /opt \
    && /opt/codeql/codeql --version
ENV PATH="/opt/codeql:${PATH}" \
    CULL_CODEQL_HOME=/opt/codeql

# cull-core 1.0.0 from its public source (github.com/cloudripper/cull), at its
# v1.0.0 release tag.
ARG CULL_CORE_PIP="cull-core @ git+https://github.com/cloudripper/cull@v1.0.0"
RUN (command -v git >/dev/null || (apt-get update && apt-get install -y --no-install-recommends git \
        && rm -rf /var/lib/apt/lists/*)) \
    && (python3 -m pip install --no-cache-dir "$CULL_CORE_PIP" \
        || python3 -m pip install --no-cache-dir --break-system-packages "$CULL_CORE_PIP") \
    && cull version --json

# The wheelhouse: cull-core (pure Python, built from the same pin) plus its
# dependencies for each CPython the target and runner images may carry (the
# codeql builder runs on the target's own base image). uv resolves each
# version's dependency set, markers included (pip download evaluates markers
# against this interpreter, not the target one); pip downloads the binary
# wheels. A Python not covered here fails that image's install, loudly.
RUN set -eu; \
    W=/opt/cull-wheelhouse; mkdir -p "$W"; \
    python3 -m pip wheel --no-cache-dir --no-deps -w "$W" "$CULL_CORE_PIP"; \
    set -- "$W"/*.whl; [ "$#" -eq 1 ]; built="$1"; \
    python3 -m pip install --no-cache-dir uv 2>/dev/null \
      || python3 -m pip install --no-cache-dir --break-system-packages uv; \
    T="$(mktemp -d)"; echo "cull-core @ file://$built" > "$T/in.txt"; \
    for v in 3.9 3.10 3.11 3.12 3.13; do \
      python3 -m uv pip compile -q --no-header --python-version "$v" \
        --python-platform x86_64-manylinux_2_17 "$T/in.txt" -o "$T/req.txt"; \
      grep -v -e '^cull-core' -e '^ *#' "$T/req.txt" > "$T/deps.txt"; \
      python3 -m pip download --no-cache-dir --no-deps --only-binary=:all: \
        --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 \
        --implementation cp --python-version "$v" -d "$W" -r "$T/deps.txt"; \
    done; \
    rm -rf "$T"; ls "$W"

# cull's settings, passed through unchanged. oss-crs gives bake the compose
# entry's additional_env (build.hcl). Unset means cull's defaults.
ARG CULL_PACKS
ARG CULL_FRONTENDS
ARG CULL_CONFIG

# Fetch into the home against the committed lock (cull/cull.lock). --locked
# verifies and never rewrites it; fetch also writes a copy to
# /opt/cull/cull.lock. Credentials are BuildKit secrets, from the host .env
# (build.hcl): each one is mounted for this RUN alone and handed to cull as a
# file. None reaches a layer, an image env, a build arg or the log. An empty
# build arg is unset, so cull's own default applies.
COPY cull/ /src/parallax/cull/
WORKDIR /src/parallax
RUN --mount=type=secret,id=cull_github_token,required=false \
    --mount=type=secret,id=cull_registries_auth,required=false \
    --mount=type=secret,id=cull_netrc,required=false \
    set -eu; \
    [ -n "${CULL_PACKS:-}" ]     || unset CULL_PACKS; \
    [ -n "${CULL_FRONTENDS:-}" ] || unset CULL_FRONTENDS; \
    [ -n "${CULL_CONFIG:-}" ]    || unset CULL_CONFIG; \
    if [ -s /run/secrets/cull_github_token ]; then export CULL_GITHUB_TOKEN_FILE=/run/secrets/cull_github_token; fi; \
    if [ -s /run/secrets/cull_registries_auth ]; then export CULL_REGISTRIES_AUTH_FILE=/run/secrets/cull_registries_auth; fi; \
    if [ -s /run/secrets/cull_netrc ]; then export NETRC=/run/secrets/cull_netrc; fi; \
    cull fetch --home /opt/cull --lock cull/cull.lock --locked --strict

# Warm the home's compile cache (<home>/codeql): a cold compile is ~225 s of
# every scan, warm ~5 s. Best effort; a scan compiles on first use.
RUN set -u; \
    for p in /opt/cull/packs/*/; do \
      [ -f "$p/qlpack.yml" ] || continue; \
      codeql query compile --threads=0 --common-caches=/opt/cull/codeql \
        --additional-packs=/opt/cull/packs "$p" >/dev/null \
      || echo "WARN: precompile of $p failed; scans compile it on first use" >&2; \
    done

# crs-trace's queries (crs/tools/trace_ql/*.ql), compiled into CodeQL's
# default cache (cold: 75-265 s a query; warm: 18-51 s).
COPY crs/crs-finder-parallax/crs/tools/trace_ql/ /opt/crs-trace-ql/
RUN mkdir -p /root/.codeql \
    && (HOME=/root codeql query compile --threads=0 /opt/crs-trace-ql/*.ql >/dev/null \
        || echo "WARN: crs-trace precompile failed; questions compile on first use" >&2)

# The bundle is complete for an offline scan, or it does not exist.
RUN cull check --offline --strict --home /opt/cull

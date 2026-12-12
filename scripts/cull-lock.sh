#!/usr/bin/env bash
# Create or refresh cull/cull.lock: the pins the prepare phase verifies with
# `cull fetch --home /opt/cull --lock cull/cull.lock --locked --strict`.
#
#   CULL_PACKS=... CULL_FRONTENDS=... CULL_CONFIG=... scripts/cull-lock.sh
#
# This is cull-core's documented first fetch: the same command without
# --locked, into a throwaway home. Run it with the CULL_PACKS, CULL_FRONTENDS
# and CULL_CONFIG your compose file sets, then commit cull/cull.lock. It needs
# cull-core 1.0.0 (`cull`) and the CodeQL bundle version that
# oss-crs/dockerfiles/cull-bundle.Dockerfile uses (CODEQL_BUNDLE_VERSION) on
# this host. Credentials come from the host .env, as in the prepare phase, and
# are handed to cull as files; cull never writes them into the lock.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"   # CULL_CONFIG paths are relative to the repository root
source "$ROOT/scripts/load-local-env.sh"
load_cull_secrets_env "$ROOT"
command -v cull >/dev/null || { echo "cull (cull-core 1.0.0) is not installed" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
secret_file() {   # NAME FILE_VAR: move a secret from the env into a 0600 file
  local name="$1" var="$2"
  [[ -n "${!name:-}" ]] || return 0
  (umask 077; printf '%s' "${!name}" > "$TMP/$name")
  export "$var=$TMP/$name"
  unset "$name"
}
secret_file CULL_GITHUB_TOKEN CULL_GITHUB_TOKEN_FILE
secret_file CULL_REGISTRIES_AUTH CULL_REGISTRIES_AUTH_FILE
secret_file CULL_NETRC NETRC

cull fetch --home "$TMP/home" --lock cull/cull.lock --strict
cull check --offline --strict --home "$TMP/home"
echo "wrote cull/cull.lock; commit it"

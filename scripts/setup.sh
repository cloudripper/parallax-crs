#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Usage: scripts/setup.sh [--check]

Clones the OSS-CRS framework into third_party/oss-crs (or $OSS_CRS_DIR) when needed and checks the local prerequisites
for the checked-in Finder/Patcher workflows. --check never changes the checkout
state.
EOF
}

CHECK_ONLY=false

while (($#)); do
  case "$1" in
    --check)
      CHECK_ONLY=true
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

status=0

note_ok() {
  printf '[ok] %s\n' "$1"
}

note_warn() {
  printf '[warn] %s\n' "$1" >&2
}

note_error() {
  printf '[error] %s\n' "$1" >&2
  status=1
}

source "$ROOT/scripts/load-local-env.sh"
load_litellm_upstream_env "$ROOT"
load_claude_oauth_env "$ROOT"

# The OSS-CRS framework checkout. Not $ROOT/oss-crs: that directory is this
# CRS's own manifest (crs.yaml, build.hcl, Dockerfiles), which OSS-CRS reads
# when it clones this repository.
OSS_CRS_DIR="${OSS_CRS_DIR:-$ROOT/third_party/oss-crs}"
OSS_CRS_URL="${OSS_CRS_URL:-https://github.com/ossf/oss-crs.git}"

if ! command -v git >/dev/null 2>&1; then
  note_error 'git is required to clone the OSS-CRS framework.'
fi

if [[ ! -f "$OSS_CRS_DIR/pyproject.toml" ]]; then
  if [[ "$CHECK_ONLY" == true ]]; then
    note_error "OSS-CRS is not at $OSS_CRS_DIR. Run scripts/setup.sh without --check."
  elif command -v git >/dev/null 2>&1; then
    printf 'Cloning OSS-CRS into %s...\n' "$OSS_CRS_DIR"
    git clone --quiet "$OSS_CRS_URL" "$OSS_CRS_DIR"
  fi
fi

if [[ -f "$OSS_CRS_DIR/pyproject.toml" ]]; then
  note_ok "OSS-CRS is at $OSS_CRS_DIR."
else
  note_error "$OSS_CRS_DIR/pyproject.toml is missing."
fi

if command -v uv >/dev/null 2>&1; then
  note_ok "uv: $(uv --version)"
  if [[ -f "$OSS_CRS_DIR/pyproject.toml" ]]; then
    if uv run --project "$OSS_CRS_DIR" python - "$ROOT" <<'PY'
from pathlib import Path
import sys

from oss_crs.src.config.crs_compose import CRSComposeConfig
from oss_crs.src.crs_compose import CRSCompose

import tempfile
root = Path(sys.argv[1])
checks = (
    ("finder-parallax.yaml", "crs-finder-parallax"),
    ("patcher-parallax.yaml", "crs-patcher-parallax"),
)

# Parses each compose file in `checks` and the CRS manifests it references
# without cloning, Docker, or LLM credentials. A temporary work directory keeps
# the repository clean.
for compose_name, crs_name in checks:
    compose_file = root / "configs" / compose_name
    config = CRSComposeConfig.from_yaml_file(compose_file)
    assert crs_name in config.crs_entries
    with tempfile.TemporaryDirectory() as work_dir:
        CRSCompose.from_yaml_file(
            compose_file, Path(work_dir), skip_crs_init=True
        )

print("Finder and Patcher compose/manifests parse successfully.")
PY
    then
      note_ok 'Finder and Patcher compose/manifest static checks passed.'
    else
      note_error 'Finder or Patcher compose/manifest static check failed.'
    fi
  fi
else
  note_error 'uv is required. Install Astral uv, then rerun this script.'
fi

if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    note_ok 'Docker daemon is reachable.'
  else
    note_error 'Docker is installed but its daemon is not reachable.'
  fi

  if docker compose version >/dev/null 2>&1; then
    note_ok 'Docker Compose v2 is available.'
  else
    note_error 'Docker Compose v2 is required by oss-crs.'
  fi
else
  note_error 'Docker and Docker Compose v2 are required for build and run phases.'
fi

if command -v nproc >/dev/null 2>&1; then
  cpu_count="$(nproc)"
  if ((cpu_count < 12)); then
    note_warn "The default compose files (configs/*-parallax.yaml) name CPUs 0-11, but nproc reports ${cpu_count}. Adjust the compose files before running."
  else
    note_ok "CPU check: ${cpu_count} logical CPUs available to this shell."
  fi
fi

if [[ -r /proc/meminfo ]]; then
  memory_kib="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
  if [[ -n "$memory_kib" ]] && ((memory_kib < 50331648)); then
    note_warn 'The default compose files (configs/*-parallax.yaml) use a 48G memory limit; the host reports less than 48G.'
  fi
fi

if [[ -n "${LITELLM_UPSTREAM_BASE_URL:-}" && -n "${LITELLM_UPSTREAM_API_KEY:-}" ]]; then
  note_ok 'LiteLLM upstream URL and API key are available for the default workflow.'
elif [[ -n "${LITELLM_UPSTREAM_BASE_URL:-}" || -n "${LITELLM_UPSTREAM_API_KEY:-}" ]]; then
  note_warn 'LiteLLM mode needs both LITELLM_UPSTREAM_BASE_URL and LITELLM_UPSTREAM_API_KEY.'
elif [[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]; then
  note_warn 'Only CLAUDE_CODE_OAUTH_TOKEN is available. Comment out the Claude compose llm_config block and use --auth-mode oauth.'
else
  note_warn 'No LiteLLM upstream credentials or Claude OAuth token were found. Finder/Patcher runs will fail before prepare/build.'
fi

if ((status != 0)); then
  exit "$status"
fi

printf 'Setup checks passed. Use scripts/run-finder.sh, scripts/run-patcher.sh or scripts/run-claude-e2e.sh for a local OSS-CRS workflow.\n'

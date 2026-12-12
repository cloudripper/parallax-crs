#!/bin/bash
#
# CRS entrypoint multiplexer.
#
# Picks the runner entrypoint from $CRS_ENTRYPOINT (default run_crs). `run_crs` is
# the supported production entrypoint; the tutorial and probe entrypoints need
# CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS=1, so a compose typo cannot select one.
set -e

EP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ep="${CRS_ENTRYPOINT:-run_crs}"
ep="${ep%.py}"   # tolerate a trailing ".py"
script="${EP_DIR}/${ep}.py"

if [[ "$ep" != "run_crs" && "${CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS:-0}" != "1" ]]; then
  echo "[entrypoint] '${ep}' is experimental. Set CRS_ENABLE_EXPERIMENTAL_ENTRYPOINTS=1 to opt in." >&2
  exit 2
fi

if [ ! -f "$script" ]; then
  echo "[entrypoint] unknown CRS_ENTRYPOINT='${CRS_ENTRYPOINT:-}' (resolved '${ep}.py' not found)" >&2
  echo "[entrypoint] available entrypoints:" >&2
  for f in "$EP_DIR"/run_crs*.py "$EP_DIR"/test_*.py "$EP_DIR"/idle.py; do
    [ -f "$f" ] && echo "  - $(basename "${f%.py}")" >&2
  done
  exit 2
fi

# Cap the open-file limit. Some hosts start containers with RLIMIT_NOFILE near
# 2^30 (containerd LimitNOFILE=infinity); the sanitizer runtime closes every fd
# up to that limit before exec'ing llvm-symbolizer, so each crash report takes
# minutes and fuzzing/replay/triage time out. Inherited by everything below.
nofile="$(ulimit -Sn)"
if [[ "$nofile" == unlimited || "$nofile" -gt 65536 ]]; then
  ulimit -Sn 65536
fi

echo "[entrypoint] CRS_ENTRYPOINT=${ep} -> exec python3 ${script} $*" >&2
exec python3 "$script" "$@"

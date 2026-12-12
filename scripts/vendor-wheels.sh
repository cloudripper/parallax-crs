#!/usr/bin/env bash
# Build the cc-fuzzer-crc adapter wheel the patcher image installs.
#
#   scripts/vendor-wheels.sh
#
# The patcher's image is built with crs/crs-patcher-parallax as its context, so
# it cannot read crs/cc-fuzzer-crc: it installs the adapter from a wheel built
# here from that source and committed under crs/crs-patcher-parallax/vendor/wheels/
# (crs/cc-fuzzer-crc/tests/test_vendored.py fails when the two differ). The
# finder's image installs the adapter straight from the source. Everything else
# comes from pinned public sources in the Dockerfiles: cc-fuzzer-core
# (CC_FUZZER_PIP) and cull-core (CULL_CORE_PIP).
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
DEST="$ROOT/crs/crs-patcher-parallax/vendor/wheels"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 -m pip wheel --quiet --no-deps -w "$TMP" "$ROOT/crs/cc-fuzzer-crc"
rm -rf "$ROOT/crs/cc-fuzzer-crc/build" "$ROOT"/crs/cc-fuzzer-crc/src/*.egg-info
rm -rf "$DEST"
mkdir -p "$DEST"
cp "$TMP"/cc_fuzzer_crc-*.whl "$DEST"/
(cd "$DEST" && sha256sum ./*.whl > SHA256SUMS)
echo "built into ${DEST#$ROOT/}:"; sed 's/^/  /' "$DEST/SHA256SUMS"

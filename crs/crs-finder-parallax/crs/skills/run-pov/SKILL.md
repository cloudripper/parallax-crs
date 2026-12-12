---
name: run-pov
description: Verify a PoV candidate with libCRS run-pov — the canonical way to reproduce a crash inside the correct target environment. A candidate counts as a real PoV only once run-pov reproduces a sanitizer or libFuzzer crash. Also covers rebuilding against a patched build and fetching clean source.
---

# Verify a PoV with libCRS run-pov

`libCRS run-pov` runs the harness on a candidate input inside the correct target
environment. It is the ONLY thing that makes a PoV "verified" — running the harness
binary yourself is fine for exploration, but a candidate counts only when run-pov
reproduces the crash.

```bash
libCRS run-pov <pov_path> <response_dir> --harness {harness}
```
- A non-zero `retcode` (in `<response_dir>/retcode`) is a reproduced crash — a verified PoV — when `<response_dir>/stderr.log` holds a sanitizer or libFuzzer crash report. libCRS also returns non-zero when the PoV never ran (runner unavailable, unknown harness) and on a libFuzzer timeout, and a report with only a memory leak does not count as a crash. `crc-promote-pov` applies these rules for you.
- Omit `--rebuild-id` to run against the base (original) build.
- `--rebuild-id <id>` runs against a patched/instrumented build (see `apply-patch-build`).

Write confirmed crashing inputs to the PoV candidates directory named in
CLAUDE.md (never `/artifacts/povs`); `crc-promote-pov <file>` triages one and
says whether it was submitted.

## Related libCRS commands
Rebuild the harness with source edits (e.g. debug logging); the rebuild id is
in `<response_dir>/rebuild_id`:
```bash
libCRS apply-patch-build <patch.diff> <response_dir> --builder-name build
```
Always pass `--builder-name build`. This CRS has several builders (fuzzing,
debug, coverage, CodeQL); without the flag the patch is compiled but no
harness binaries are kept, and `run-pov --rebuild-id` then fails with
"404 Not Found".
Fetch clean source for reference (`source_type` = `fuzz-proj` | `target-source`):
```bash
libCRS download-source <source_type> <dst_dir>
```

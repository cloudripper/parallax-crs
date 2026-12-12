"""cc-fuzzer core + cull, adapted to the ParallaxCRS finder and patcher.

The judgement (triage, policy, patch validation, clusters, ledger, cull
intake) lives in cc_fuzzer_core; this package only maps it onto OSS-CRS:
libCRS for replay and builds, /artifacts/povs and /patches for submission,
and our own prompts.

    profile     fuzz-config.json for each node (verification, policy, gates)
    campaign    the per-container campaign directory the core writes state to
    libcrs      libCRS run-pov / apply-patch-build / apply-patch-test, one call each
    oracle      verify-request/v1 -> libCRS run-pov on the base build
    localrun    replay a PoV locally the way run-pov runs it in the sidecar
    devnull     keep /dev/null a device the target cannot delete
    policy      the CRC submission policy (memory safety; delta: in the diff)
    scoring     which hangs and OOMs score on a harness, and which we submit
    basecheck   delta mode: does a crash reproduce on the pre-delta build?
    promote     triage a PoV candidate; the only writer of /artifacts/povs
    cullflow    cull intake, diff-first queue, cards, feedback, hints
    cardsweep   a fast model's 0-10 score for the head of the full-mode queue
    rounddigest what each model round did, for the rounds after it
    budget      ledger rows from a Claude CLI run, the guard, budget errors
    streamfix   loopback proxy that repairs LiteLLM's Anthropic event stream
    runners     patch.build / pov / test commands for crs.check_patch
    patchsel    patcher: triage + cluster, validate candidates, submit once
    gatehook    PreToolUse hook: agents never write submission directories
    hosthooks   Claude Code hooks: dedup, sweep gate, governor, orchestration
    report      the audit bundle submitted at exit
    paths       where things live in the container (env-overridable)
"""

__version__ = "1.0.0"

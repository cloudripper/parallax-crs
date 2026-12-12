# cull-core lock and configuration for the finder

The prepare phase verifies its fetch against `cull/cull.lock`:

    cull fetch --home /opt/cull --lock cull/cull.lock --locked --strict

- `cull.lock`: cull-core 1.0.0's default packs, pinned against CodeQL 2.25.6
  (the bundle the prepare phase installs). With other `CULL_PACKS`,
  `CULL_FRONTENDS` or `CULL_CONFIG`, regenerate it with `scripts/cull-lock.sh`
  and commit it.
- `*.toml`: optional cull configuration, named in `CULL_CONFIG` as
  `cull/<file>.toml`.

How settings and credentials reach cull: [docs/cull.md](../docs/cull.md).
Never put credentials in this directory.

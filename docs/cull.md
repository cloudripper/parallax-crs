# Passing settings into cull from OSS-CRS

The ParallaxCRS finder ranks bug candidates with
[cull-core](https://github.com/cloudripper/cull) 1.0.0. cull-core owns the
contract: what each setting means, its format, the home, the lock and the exit
codes. This page only covers how to get settings from OSS-CRS to cull. For the
contract itself, see cull-core's documentation:
<https://github.com/cloudripper/cull/tree/main/docs>.

Parallax adds no settings of its own. It passes yours through unchanged.

## Where cull runs

| Phase | Image | What runs |
|-------|-------|-----------|
| prepare (`oss-crs prepare`) | cull bundle, `oss-crs/dockerfiles/cull-bundle.Dockerfile`, wired in `oss-crs/build.hcl` | installs cull-core 1.0.0 from `git+https://github.com/cloudripper/cull@v1.0.0`, then `cull fetch --home /opt/cull --lock cull/cull.lock --locked --strict` |
| build-target, `codeql-build` step | `oss-crs/dockerfiles/codeql-builder.Dockerfile` | copies `/opt/cull` from the bundle; `cull check --offline --strict`, `cull version --json`, `cull scan --offline` |
| run | `oss-crs/dockerfiles/runner.Dockerfile` | the same, for the run-time fallback scan |

Only the prepare phase reaches the network for cull. Every later image copies
`/opt/cull` and installs cull from the bundle's wheelhouse with `--no-index`.
Each scan runs offline after `cull check --offline --strict`, so a missing
pack, plugin or dependency fails the image or the step, loudly. Each scan logs
`cull version --json`.

## Settings: the compose file

`oss-crs/crs.yaml` declares three optional envs. Unset means cull's defaults
run. Set any of them under the finder's `additional_env` in your compose file:

```yaml
crs-finder-parallax:
  source:
    url: https://github.com/cloudripper/parallax-crs.git
    ref: main
  additional_env:
    CULL_PACKS: "mypacks=github:example/cull-packs@<commit>"
    CULL_FRONTENDS: "myfront=github:example/cull-frontends@<commit>"
    CULL_CONFIG: cull/packs.toml
```

| Env | Passed to cull as |
|-----|-------------------|
| `CULL_PACKS` | `CULL_PACKS`, unchanged |
| `CULL_FRONTENDS` | `CULL_FRONTENDS`, unchanged |
| `CULL_CONFIG` | `CULL_CONFIG`, unchanged. cull resolves the paths against the working directory, which is the repository root, so keep the files under `cull/` and name them as `cull/<file>.toml`. |

OSS-CRS hands the compose entry's `additional_env` to bake in the prepare
phase, where these become build args of the cull bundle. It also hands them
to the build and run containers, so cull sees the same settings wherever it
runs. Never put a credential in them: cull refuses a source that carries one.

## Secrets: the host `.env`

Credentials for private sources come only from the host environment, never
from the compose file. OSS-CRS copies `additional_env` into every container and
into the compose files it writes, but it gives the host environment only to
bake.

| Host env | BuildKit secret id | Handed to cull as |
|----------|--------------------|-------------------|
| `CULL_GITHUB_TOKEN` | `cull_github_token` | `CULL_GITHUB_TOKEN_FILE=/run/secrets/cull_github_token` |
| `CULL_REGISTRIES_AUTH` | `cull_registries_auth` | `CULL_REGISTRIES_AUTH_FILE=/run/secrets/cull_registries_auth` |
| `CULL_NETRC` | `cull_netrc` | `NETRC=/run/secrets/cull_netrc` |

`oss-crs/build.hcl` turns each one that is set into a BuildKit secret that
bake reads from the environment (`env=NAME`), so bake never interpolates or
prints the value. The cull bundle mounts each secret for the single
`cull fetch` step. A secret never reaches an image, a layer, an image env, a
build arg or a log. After fetching, `cull fetch --strict` checks the home for
leaked secrets.

Example `.env` at the repository root. It is gitignored; never commit it:

```dotenv
# cull-core credentials for private pack sources (prepare phase only)
CULL_GITHUB_TOKEN=github_pat_xxxxxxxxxxxxxxxxxxxx
# CodeQL's format: <registry_url>=<token>, comma-separated
CULL_REGISTRIES_AUTH=https://containers.ghe.example/v2/=xxxxxxxx
# the contents of a netrc file; one line is a valid netrc
CULL_NETRC=machine git.example.com login ci password xxxxxxxx
```

`scripts/run-finder.sh` loads these three names, and only these, from `.env`
without evaluating it as shell code. If you call `oss-crs prepare` yourself,
export them in that shell first.

## The lock

`--locked` makes the prepare phase verify the fetch against the committed
`cull/cull.lock` and never rewrite it. fetch also writes a copy into the home
(`/opt/cull/cull.lock`). If you change `CULL_PACKS`, `CULL_FRONTENDS` or
`CULL_CONFIG`, regenerate the lock with the same values, using cull-core's
first fetch (without `--locked`), and commit it:

```sh
CULL_PACKS="..." scripts/cull-lock.sh     # writes cull/cull.lock
```

The committed lock pins cull-core 1.0.0's default packs against the CodeQL
bundle the prepare phase installs (2.25.6). Without a lock, `cull fetch
--locked` exits 3 and the prepare phase fails.

## Pinning cull-core

The Dockerfile installs `cull-core @ git+https://github.com/cloudripper/cull@v1.0.0`
(`CULL_CORE_PIP` in `cull-bundle.Dockerfile`), cull-core's v1.0.0 release
tag. To move to a new cull-core release, change the tag and regenerate
`cull/cull.lock`.

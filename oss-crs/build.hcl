// ParallaxCRS finder: the oss-crs prepare phase (docker buildx bake).
//
// Builds the cull bundle, parallax-crs-cull-bundle:<version>
// (oss-crs/dockerfiles/cull-bundle.Dockerfile). The codeql builder and the
// runner copy /opt/cull and the rest from it; nothing fetches after this.
// See docs/cull.md.
//
// oss-crs runs bake from the repository root. Bake sees the host env plus the
// compose entry's additional_env, and each variable below takes its value from
// there.
//
// Settings, from the compose file's additional_env, passed to cull unchanged
// as build args. Unset means cull's defaults:
//   CULL_PACKS, CULL_FRONTENDS, CULL_CONFIG
//
// Secrets, from the host .env only (never the compose file):
//   CULL_GITHUB_TOKEN, CULL_REGISTRIES_AUTH, CULL_NETRC
// Each becomes a BuildKit secret that bake reads from the environment
// (env=NAME), so its value is never interpolated here, never a build arg, and
// never printed by `bake --print`. The Dockerfile hands it to cull as a file:
// /run/secrets/<id> via CULL_GITHUB_TOKEN_FILE, CULL_REGISTRIES_AUTH_FILE and
// NETRC.

variable "VERSION" { default = "dev" }

variable "CULL_PACKS" { default = "" }
variable "CULL_FRONTENDS" { default = "" }
variable "CULL_CONFIG" { default = "" }

// Read only to leave out a secret that is not set; never interpolated.
variable "CULL_GITHUB_TOKEN" { default = "" }
variable "CULL_REGISTRIES_AUTH" { default = "" }
variable "CULL_NETRC" { default = "" }

group "default" {
  targets = ["cull-bundle"]
}

target "cull-bundle" {
  context    = "."
  dockerfile = "oss-crs/dockerfiles/cull-bundle.Dockerfile"
  tags       = ["parallax-crs-cull-bundle:${VERSION}"]
  args = {
    CULL_PACKS     = CULL_PACKS
    CULL_FRONTENDS = CULL_FRONTENDS
    CULL_CONFIG    = CULL_CONFIG
  }
  secret = compact([
    CULL_GITHUB_TOKEN != "" ? "id=cull_github_token,env=CULL_GITHUB_TOKEN" : "",
    CULL_REGISTRIES_AUTH != "" ? "id=cull_registries_auth,env=CULL_REGISTRIES_AUTH" : "",
    CULL_NETRC != "" ? "id=cull_netrc,env=CULL_NETRC" : "",
  ])
  output = ["type=docker"]
}

# wist-center

Aggregation and governance service for the **wist** control plane.

[![Build & Test](https://github.com/dayu-sec/wist-center/actions/workflows/build-and-test.yml/badge.svg)](https://github.com/dayu-sec/wist-center/actions/workflows/build-and-test.yml)
[![codecov](https://codecov.io/gh/dayu-sec/wist-center/branch/main/graph/badge.svg)](https://codecov.io/gh/dayu-sec/wist-center)
[![dependency status](https://deps.rs/repo/github/dayu-sec/wist-center/status.svg)](https://deps.rs/repo/github/dayu-sec/wist-center)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`wist-center` sits above the per-fleet [`wist-gateway`](https://github.com/dayu-sec/wist-gateway)
instances. Each gateway registers with the center, pulls its initial `config.toml` from it, and
reports gateway and agent status back to it. On top of that plane the center exposes the admin API
consumed by [`wist-center-web`](https://github.com/dayu-sec/wist-center-web): fleet status,
instance provisioning, customer binding, release publishing, and upgrade-plan approval.

Gateway state lives in PostgreSQL, or in a JSON file when no database is configured. Time-series
history is optional (VictoriaMetrics) and so is S3-compatible object storage for release
artifacts.

## Features

- **Gateway onboarding** — one-time **link token** (renamed from “bootstrap”), initial `config.toml` provisioning with
  a derived RegistToken, plus client-certificate (mTLS) rotation and verification.
- **Status ingestion** — accepts gateway status reports and the per-gateway agent status lists;
  optionally pushes each report to VictoriaMetrics for history.
- **Fleet admin API** — gateway list and status cards, per-gateway status / uptime / history,
  agent lists, per-agent history, and lifecycle transitions.
- **Instance provisioning** — create management instances, bind gateways to customers, and read
  the initial config from the admin side.
- **Release and upgrade** — publish `wist-agentd` / `wist-gateway` artifacts to a local directory
  or object storage, and create / list / approve multi-step upgrade plans.
- **Auth and rate limiting** — admin bearer token (SHA-256, constant-time compare) and gateway
  client certificates (mTLS, verified against CA-G on the TLS handshake); per-peer-IP rate limiting
  that deliberately ignores the spoofable `x-real-ip` and `x-forwarded-for` headers.
- **Two storage backends** — PostgreSQL when a database URL is set, otherwise a plain JSON file
  store, so `cargo test` and local runs need no infrastructure.

## Building

```bash
cargo build --release
```

This produces the `wist-center` binary in `target/release/`.

## Quick start

```bash
cargo run
```

With no configuration at all, the service listens on `127.0.0.1:3100`, keeps its state under the
config file's directory (`<config dir>/state/`; with no config file, that is the working
directory), and runs *without* admin authentication — that mode is for local development only.

To bring up PostgreSQL and VictoriaMetrics as well:

```bash
docker compose up -d          # PostgreSQL :55432, VictoriaMetrics :8428

export WARP_INSIGHT_CENTER_DATABASE_URL=postgres://demo:demo@127.0.0.1:55432/insight_demo
export WARP_INSIGHT_CENTER_VICTORIAMETRICS_URL=http://127.0.0.1:8428
# Admin token is NOT an env var: set `server.admin_token` in the config file
# (e.g. ./wist-center.toml). Leave it empty → local dev runs with no auth.

cargo run
```

The credentials in `docker-compose.yml` (`demo` / `demo`) are demo-only. The PostgreSQL schema is
applied automatically from [`docker/initdb/01_schema.sql`](docker/initdb/01_schema.sql): the compose
`initdb` runs it on the **first** start of the data volume, and the center re-applies the same
(idempotent) file on **every** start — so a schema change (a new column) also lands on databases
that already exist. Re-applying is best-effort: a database user without DDL rights only gets a
startup warning, and the operator applies the file by hand.

Exported variables only last for that shell, so the admin token changes on every launch. To keep one
around, use a config file instead:

```bash
wist-center init-config          # ./wist-center.toml, random admin token + HMAC secret
cargo run
```

[`examples/local-dev.toml`](examples/local-dev.toml) is the same thing spelled out, ready to copy.
See [Configuration](#configuration).

## Configuration

Settings are resolved in three layers, each overriding the one before it; see
[`src/config.rs`](src/config.rs) for the full definition.

1. the TOML file at `./wist-center.toml` (relative to the working directory; point
   `WIST_CENTER_CONFIG` elsewhere to change that; a missing file is simply skipped, so the binary
   also runs on environment variables alone),
2. `WARP_INSIGHT_CENTER_*` environment variables,
3. built-in defaults.

### Configuration file

Generate a file rather than hand-editing one — `init-config` fills in freshly random credentials:

```bash
wist-center init-config                      # ./wist-center.toml
wist-center init-config /etc/wist-center.toml
```

It prints the generated admin token and HMAC secret once, and refuses to overwrite an existing
file (rotating those credentials invalidates the token you already handed out, so the overwrite has
been made deliberate: delete the file or pass another path). This is what makes the admin token
survive restarts — otherwise it has to be re-pasted into the admin UI every launch.

A ready-to-run example, with every key spelled out and the production caveats inline, lives at
[`examples/local-dev.toml`](examples/local-dev.toml):

```bash
cp examples/local-dev.toml ./wist-center.toml
```

Its values are the built-in defaults (`admin_token = "dev-admin-token"` is a weak dev-only value),
so it doubles as the annotated reference for the schema. [`wist-center.toml`](wist-center.toml) in
the repository root is the template `init-config` renders and defines the generated shape; it holds
exactly the same set of keys, which a test keeps that way.

In the file:

- values may reference the environment as `${VAR}`; an unset variable is a load error.
- relative paths (`store.store_path`, `artifacts.dir`, `security.ca_cert_path`) resolve against the
  directory holding the file.
- every key maps to the environment variable of the same meaning in the table below, so the file is
  simply a place to put the values that should outlive a shell. (`enrollment.gateway_credentials`
  is a TOML array of `gateway_id:token` entries; the variable takes the same entries comma-joined.)
- the file is the **rendered / deliverable** half. The site fact `server.public_url` lives in the
  **site layer**, split into a **declaration** and its **values**: the declaration
  (`wist-center-pub.toml`, next to this one, or the path given by `WARP_INSIGHT_CENTER_PUB_CONFIG`)
  holds only the `${VAR}` reference; the value comes from the process environment or the sibling
  `.env` (next to the declaration, or the path given by `WARP_INSIGHT_CENTER_ENV_FILE`). The
  declaration is loaded **alongside** the main file: sections may overlap, but a **leaf key in both
  files is refused at startup** (a key has exactly one owner). Re-rendering the main file therefore
  never clobbers the site's public URL, and re-rendering the declaration never clobbers the value
  (the value is not in there).

### Program credentials (`wist-cred` verifier)

`wist-center` can act as a verifier (the “X” side) of [`wist-cred`](https://github.com/dayu-sec/wist-cred).
When `[credentials].enabled = true` the process starts a **separate internal mTLS listener**
(default `0.0.0.0:3103`, container port `3103`) that accepts credential digests pushed by cred and
answers `/healthz` for the heartbeat. The admin plane then accepts `Authorization: Bearer <token>`
from a credential **before** falling back to the legacy `server.admin_token` (break-glass only —
matches are logged at `warn`).

```toml
[credentials]
enabled = true
listen_addr = "0.0.0.0:3103"
store_path = "state/credentials.json"   # sha256 digests only; not in PostgreSQL
audience = "wist-center"                # must equal the cred authentication-system name
allowed_issuers = ["wist-cred"]         # client certificate identity signed by CA-I
known_roles = ["admin", "read"]
admin_roles = ["admin"]                 # empty = no role gate
server_cert_path = "/wist-center/ca/cred/server.crt"   # signed by cred's CA-S
server_key_path = "/wist-center/ca/cred/server.key"
client_ca_path = "/wist-center/ca/cred/client-ca.pem"   # CA-I public certificate
```

The TLS material and the issuer signing public key are produced by cred’s one-shot onboarding
command (private keys are generated on this host; only a CSR is sent to cred). They are **not** the same server certificate used by the
gateway plane: cred only trusts certificates signed by its own CA-S. The digest store is verifier
state, not business data — it survives restarts and is deliberately kept out of PostgreSQL.

Roles: a credential with `admin` reaches `/api/v1/admin/**`; `read` authenticates but gets
`403 admin_role_required`. Unusable credentials get distinct `401` codes so clients can react:
`admin_credential_expired` (renew it), `admin_credential_revoked`, `admin_credential_unknown`;
any other invalid token still gets `invalid_admin_bearer_token` (the break-glass token is tried
first in every case). With both `[credentials]` and `server.admin_token`
absent, the admin plane keeps the development behaviour of accepting unauthenticated requests.

### Package sources (auto-detect the latest)

The install-package entry does **not** ask for a version after the first import. It takes the most
recently recorded version as the base and asks for the newest one. Sources are probed in this order:

1. **Hub** (`[packages.hub]`, if configured) — `GET {base}/open/v1/components/{component}/downloads`
   returns the latest version and package list (sha256 / file / download URL) in one call;
2. **GitHub** — releases are listed (newest first);
3. **COS** — a COS-only deployment probes the next patch versions under the configured prefix
   (`v0.1.46-alpha` → `v0.1.47-alpha`, …, stopping after three consecutive misses).

A Hub failure (network, 401/403, component not synced, or no usable packages) is logged and falls
back to GitHub / COS; an explicit `?source=hub` does not fall back and returns `502` with the Hub
error. When a newer version is found the page fills the artifact URLs and digests automatically and
leaves the submit button. The first import (nothing recorded) uses the same source order; a COS-only
component without a recorded version keeps the manual version field.
`GET /api/v1/admin/package-sources/latest?component=&base_version=&source=hub|github|cos&target=txc-cn`
backs this; `POST /api/v1/admin/hub/resolve` (`{component, version?, target?}`) resolves a specific
Hub version for the one-click form; `GET /api/v1/admin/package-sources` returns the configured
locations plus `hub.base_url` / `hub.targets` (never credentials). `target` is one of
`txc-cn | txc-hk | ali-cn | ali-hk | aws-cn | aws-hk` (Hub cloud × region). No background polling or bucket listing is involved — the COS bucket stays
public-read. Set `WIST_CENTER_GITHUB_TOKEN` (fallback `GITHUB_TOKEN`): anonymous GitHub requests
are limited to 60/hour, and the auto-detection makes two calls per page load.

```toml
[packages]

# Optional Hub source. base_url is the Hub console's read-only "call base URL"
# (Hub's [open].public_base_url); an admin base ending in /api is also accepted.
[packages.hub]
base_url = "https://hub.example:19445"
token = "${SEC_HUB_SOURCE_TOKEN}"  # wcr_… with download role + resources.components

[[packages.sources]]
component = "wist-agentd"                # same segment as /api/v1/admin/releases/:component
github_repo = "dayu-sec/wist-agentd"     # https://github.com/<owner>/<repo>/releases/tag/<version>
cos_bucket = "github-1347593047"           # <bucket>/<prefix>/<version>
cos_prefix = "wist-agentd"               # defaults to the repository name
cos_region = "ap-hongkong"              # optional; when set the virtual-host URL carries the region
```

`GET /api/v1/admin/package-sources` returns these locations (never credentials). GitHub and COS can
be configured together; if neither is configured (and Hub has no data) the page falls back to
pasting a full URL. Hub assets use the download URL returned by the Hub API (`packages[].url`, a
short-lived presigned object-storage URL); if a package has no `url`, the stable `download_path`
URL (`/open/v1/download/...?storage=…`) is used instead and the release download worker attaches
the Hub bearer token only for URLs under the configured Hub base (never to third-party presigned
URLs).

### Rule / config publish entries (`wparse-rules` / `wparse-infra` / `wparse-infra-platform`)

Two admin entries read a repo's tag list and publish a selected tag through the **same**
`gateway_commands` queue used by the wparse-proxy. gwlinkd's `wparse_relay` executes it with no
gateway change: the command is still `kind=proxy` + `POST /admin/v1/reloads/model`.

Publishing goes through the **same approval gate as every other release**: `POST …/publish` only
creates a rollout plan (`action = wparse-release`, single phase, `status = draft`) and returns
`201` with that plan. Nothing is queued yet. The plan shows up on the *release execution* page; once
an operator approves it (`POST /api/v1/admin/rollout-plans/approve`), the center enqueues one reload
per target and backfills each entry from the command result. This action is **center-executed**, so
the gateway-facing `GET /api/v1/gateway/upgrade-plan` skips it.

```http
GET  /api/v1/admin/wparse/repos
GET  /api/v1/admin/wparse/repos/{name}/tags?limit=100&refresh=false
POST /api/v1/admin/wparse/repos/{name}/publish        # 201 → { plan, repo, group, tag, commit, tag_verified }
POST /api/v1/admin/rollout-plans/approve              # { plan_id } → draft becomes rolling + commands enqueued
```

```toml
[wparse_release]
enabled = true
# 0 is rejected; the page uses this TTL before asking the provider again.
tag_cache_seconds = 60
# false = the page may only pick a tag from the list.
allow_manual_tag = false
max_targets = 20
# Git Proxy base URL reachable from gateways (used by install-all to build WPARSE_PROJECT_*_REPO).
git_proxy_base = "https://wp-git.example.com:18082"

[[wparse_release.repos]]
name = "wparse-rules"          # fixed route segment used by the UI
group = "models"               # models | infra
provider = "cnb"              # cnb | github | manual
repo = "dy-sec/jingang-cust/wist/wp-rules"
token = "${SEC_WP_GIT_PUB_TOKEN}"   # CNB access token needs repo-release:r
tags_limit = 100

[[wparse_release.repos]]
name = "wparse-infra"
group = "infra"
mode = "self"                  # self (customer-managed) | platform (operations platform)
provider = "cnb"
repo = "dy-sec/jingang-cust/wist/wp-infra"
token = "${SEC_WP_GIT_PUB_TOKEN}"
tags_limit = 100

[[wparse_release.repos]]
name = "wparse-infra-platform"
group = "infra"
mode = "platform"
provider = "cnb"
repo = "dy-sec/jingang-cust/wist/wp-infra-platform"
token = "${SEC_WP_GIT_PUB_TOKEN}"
tags_limit = 100
```

A `group` may contain multiple repos only when each one names a distinct `mode` (`self` / `platform`).
In that case the gateway deployment mode decides which infra repo an `install-all` install pulls
(`/api/v1/gateway/install-all?gateway_id=..&token=..&mode=platform|self`, default `self`).
When publishing, target gateways must match the repo's `mode`; gateways that have not reported a
`deployment_mode` (older gateway / gwlinkd) are treated as `self`.

The tag list is read-only and works even when `[wparse_proxy].enabled = false`; publishing requires
both `[wparse_release].enabled` and an active wparse-proxy (PostgreSQL). Tokens are never returned by
the API and are expanded from `${SEC_...}`, so the same `.wist` read token used by the Git Proxy can
be reused. Approval needs an active wparse-proxy as well — if the queue is unreachable the plan stays
`draft` instead of silently becoming an approved plan that never dispatched anything.

### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `WARP_INSIGHT_CENTER_LISTEN` | `127.0.0.1:3100` | HTTP listen address. |
| `WARP_INSIGHT_CENTER_ADMIN_ADDR` | *(unset)* | Admin-face listener (`/api/v1/admin/**`); unset keeps the legacy single-listener behavior. |
| `WARP_INSIGHT_CENTER_INTERNAL_ADDR` | *(unset)* | Optional dedicated platform-service listener (`/api/v1/open/atlas/**`); unset means these routes are served on the open listener (`server.open_addr`). |
| `WARP_INSIGHT_CENTER_PUBLIC_URL` | `https://center.warpinsight.example` | Externally reachable base URL, used to build the gateway init URL. Must fall inside the control-center certificate SANs. Overrides the site layer. |
| `WARP_INSIGHT_CENTER_HMAC_SECRET` | dev placeholder | HMAC-SHA256 key used to derive RegistTokens. **Must be set in production.** Rotating it does not invalidate existing credentials, since only the derived hashes are stored. |
| `WARP_INSIGHT_CENTER_DATABASE_URL` | *(unset)* | PostgreSQL DSN. Unset or empty → JSON file store. |
| `WARP_INSIGHT_CENTER_STORE_PATH` | `state/warp-insight-center-store.json` (under the config-file directory) | JSON store path. |
| `WARP_INSIGHT_CENTER_PUB_CONFIG` | `wist-center-pub.toml` (next to the config file) | Path to the site-layer **declaration** (only `${VAR}` references, no values). Loaded alongside the main file; the same leaf key in both → startup refused. `init-config` writes a skeleton. |
| `WARP_INSIGHT_CENTER_ENV_FILE` | `.env` (next to the declaration) | Path to the site-layer **values** file interpolated into the declaration's `${VAR}` (process environment wins over it). `init-config` writes a skeleton. |
| `WARP_INSIGHT_CENTER_VICTORIAMETRICS_URL` | *(unset)* | VictoriaMetrics base URL. Unset or empty → no time-series push. |
| `WARP_INSIGHT_CENTER_GATEWAY_CREDENTIALS` | *(unset)* | `gateway_id:token,...` seeds written into the store at boot when missing. |
| `WARP_INSIGHT_CENTER_CREDENTIAL_TTL_SECONDS` | `2592000` (30 days) | Gateway **client-certificate** lifetime (register/renew). |
| `WARP_INSIGHT_CENTER_LINK_TTL_SECONDS` | `900` (15 minutes) | One-shot **link** token lifetime (provision/link-token). Expired → must re-issue. |
| `WARP_INSIGHT_CENTER_ARTIFACT_DIR` | `artifacts` | Local release-artifact directory. |
| `WARP_INSIGHT_CENTER_OBJECT_STORAGE_ENDPOINT` | *(unset)* | S3-compatible endpoint (MinIO, AWS S3, …). |
| `WARP_INSIGHT_CENTER_OBJECT_STORAGE_BUCKET` | *(unset)* | Bucket that holds release artifacts. |
| `WARP_INSIGHT_CENTER_OBJECT_STORAGE_ACCESS_KEY` | *(unset)* | Object-storage access key. |
| `WARP_INSIGHT_CENTER_OBJECT_STORAGE_SECRET_KEY` | *(unset)* | Object-storage secret key. |
| `WARP_INSIGHT_CENTER_CA_CERT_PATH` | `<config dir>/ca/control-center.pem` | Trust root handed to gateways as their trust bundle. Missing file → no trust bundle. |
| `WARP_INSIGHT_CENTER_GATEWAY_CLIENT_CA_CERT_PATH` / `..._KEY_PATH` | `<config dir>/ca/gateway-client-ca.{pem,key.pem}` | The **gateway client-certificate CA (CA-G)**, separate from the server CA. Read if present; generated in place only when **both** are missing. |
| `WARP_INSIGHT_CENTER_SERVER_CERT_PATH` | *(unset)* | Server TLS certificate (PEM). Set **together with** the key → the center serves HTTPS and verifies gateway client certificates (CA-G); unset → plain HTTP. |
| `WARP_INSIGHT_CENTER_SERVER_KEY_PATH` | *(unset)* | Server TLS private key (PEM). |
| `WARP_INSIGHT_CENTER_PROTOCOL_VERSION` | `1.0` | Gateway ↔ center wire protocol version. |
| `WARP_INSIGHT_CENTER_GATEWAY_IMAGE` | `wist-gateway:latest` | Image reference used in the generated gateway install command. |
| `WIST_CENTER_GITHUB_TOKEN` | *(unset; falls back to `GITHUB_TOKEN`)* | Token used to list / resolve GitHub releases (auto-detect latest, one-click fill). Anonymous requests are limited to 60/hour; set it for private repos or frequent checks. |
| `WIST_CENTER_JOB_RETENTION_DAYS` | `7` | How many days terminal background jobs (succeeded / failed / canceled) are kept before the hourly cleanup removes them. `0` (or a negative / non-numeric value) disables cleanup — the default is never applied to a value you explicitly set, so a typo can't silently delete history. |

All four `..._OBJECT_STORAGE_*` variables must be set together; if any is missing, release
artifacts are written to `ARTIFACT_DIR` instead.

For the on/off settings (`DATABASE_URL`, `VICTORIAMETRICS_URL`, `..._OBJECT_STORAGE_*`) an
explicitly empty variable means "turn this off" and does override the file value — that is how a
launcher disables a dependency it probed but does not want. For every other variable an empty value
counts as unset, leaving the file value in place.

## HTTP API

### Gateway-facing

Authenticated by the gateway's own credential:

| Method | Path | Credential |
| --- | --- | --- |
| `POST` | `/api/v1/gateway/register` | one-time enrollment token carried in the request body; returns a client certificate |
| `GET` | `/api/v1/gateway/link-upstream` | one-time link token before initialization; client certificate (mTLS) afterwards |
| `POST` | `/api/v1/gateway/status` | client certificate (mTLS) |
| `POST` | `/api/v1/gateway/agents/status` | client certificate (mTLS) |
| `POST` | `/api/v1/gateway/credentials:renew` | client certificate (mTLS); the old certificate is invalidated on success |
| `POST` | `/api/v1/gateway/credentials/verify` | client certificate (mTLS) |
| `GET` | `/api/v1/gateway/atlas/snapshots/:kind?gateway_id=<id>` | client certificate (mTLS); tenant comes from the gateway's customer binding |

### Admin-facing

All require the admin Bearer token:

| Method | Path |
| --- | --- |
| `GET` | `/api/v1/admin/gateways` |
| `GET` | `/api/v1/admin/gateways/status` |
| `GET` | `/api/v1/admin/gateways/:gateway_id/status` |
| `GET` | `/api/v1/admin/gateways/:gateway_id/status/uptime` |
| `GET` | `/api/v1/admin/gateways/:gateway_id/status/history` |
| `GET` | `/api/v1/admin/gateways/:gateway_id/agents` |
| `GET` | `/api/v1/admin/gateways/:gateway_id/agents/:agent_id/history` |
| `GET` | `/api/v1/admin/gateways/:gateway_id/lifecycle` |
| `POST` / `GET` | `/api/v1/admin/gateways/instances` |
| `GET` | `/api/v1/admin/gateways/:gateway_id/config` |
| `POST` | `/api/v1/admin/gateways/bind` |
| `POST` | `/api/v1/admin/gateways/:gateway_id/wp-ins-id:release`（仅已归档网关；释放实例号） |
| `POST` | `/api/v1/admin/gateways/:gateway_id/archive`（归档 / 取消归档；只允许归档离线网关） |
| `POST` | `/api/v1/admin/gateways/:gateway_id/quarantine`（隔离 / 解除隔离；隔离后不再向它下发计划 / 命令） |
| `POST` | `/api/v1/admin/policies/global` |
| `POST` / `GET` | `/api/v1/admin/commands` |
| `POST` | `/api/v1/admin/commands/:command_id/dispatch` |
| `POST` | `/api/v1/admin/commands/:command_id/cancel` |
| `GET` | `/api/v1/admin/commands/:command_id` |
| `GET` | `/api/v1/admin/commands/:command_id/targets/:target_command_id` |
| `GET` | `/api/v1/admin/package-sources` |
| `GET` | `/api/v1/admin/package-sources/latest` (`?component=…&base_version=…&source=…`) |
| `POST` | `/api/v1/admin/hub/resolve`（`{component, version?, target?}`，按 wist-hub 查指定/最新版本） |
| `POST` / `GET` | `/api/v1/admin/releases/:component`（POST 只入队；`Prefer: respond-async` → 202 job） |
| `POST` | `/api/v1/admin/releases/:component/batch`（同上，异步任务） |
| `POST` | `/api/v1/admin/releases/:component/:version/status` |
| `GET` | `/api/v1/admin/release-jobs`（`?limit=&component=`，新→旧） |
| `GET` | `/api/v1/admin/release-jobs/:job_id`（`queued` / `running` / `succeeded` / `failed` / `canceled`） |
| `GET` | `/api/v1/admin/jobs`（`?queue=&kind=&state=&subject=&limit=`，通用任务列表；默认 20、最多 200） |
| `GET` | `/api/v1/admin/jobs/:job_id`（通用任务详情） |
| `POST` | `/api/v1/admin/jobs/:job_id/cancel`（仅 `queued` 可取消；其它状态回 409） |
| `POST` / `GET` | `/api/v1/admin/rollout-plans` (`?include_archived=true` on list) |
| `POST` | `/api/v1/admin/rollout-plans/approve` |
| `POST` | `/api/v1/admin/rollout-plans/advance` |
| `GET` | `/api/v1/admin/rollout-plans/:plan_id` |
| `DELETE` | `/api/v1/admin/rollout-plans/:plan_id`（只删终结态；物理删除不可恢复） |
| `POST` | `/api/v1/admin/rollout-plans/:plan_id/archive` |
| `GET` | `/api/v1/interfaces/openapi.json` / `/api/v1/interfaces/llms.txt` |
| `GET` | `/api/v1/admin/interfaces/gateway/openapi.json` / `gateway/llms.txt` |
| `GET` | `/api/v1/admin/interfaces/internal/openapi.json` / `internal/llms.txt` |

> `GET /api/v1/interfaces/openapi.json` (OpenAPI 3.1 JSON) and `GET /api/v1/interfaces/llms.txt`
> (compact Markdown) are public, unauthenticated AI-readable overviews covering all faces
> (gateway / internal / open); each path in the JSON uses path-level `servers` to carry its face
> base URL. The `GET /api/v1/admin/interfaces/**`
> groups expose per-face OpenAPI 3.1 specs plus compact `llms.txt` documents; they live only on
> the admin listener (`/api/v1/admin/**`) and require the admin bearer token.

> Remote package ingestion runs through the generic `jobs` queue (`infra::jobs`,
> `kind = release-download`). A submit writes one job row and returns a job id; the worker
> downloads / verifies / mirrors / records it, updating `progress` as it goes. The
> `/releases/*` and `/release-jobs/*` shapes are unchanged. Queued jobs can be canceled via
> the generic cancel endpoint; terminal jobs are kept for `WIST_CENTER_JOB_RETENTION_DAYS`
> (7 by default), then cleaned up. `subject` is the release component, so
> `/admin/jobs?subject=<component>` and `/admin/release-jobs?component=<component>` return the
> same rows — filtering happens in the store, before `limit`, so a busy queue can't push the
> tasks you asked for out of the window.

> `POST /api/v1/gateway/agents/dispatch` is retired: it used to sit under the `/gateway/` prefix
> while requiring the admin token, which was the wrong face. It now returns `410 Gone` with
> `Location: /api/v1/admin/commands`. The new entry point is `POST /api/v1/admin/commands`
> and requires an `Idempotency-Key` header. The current implementation enables two kinds
> (`gateway.diagnose`, `gateway.restart-process`); other kinds return `command_kind_not_allowed`.
> Contract: `wist-design/doc/design/center/center-open-api.md` §6.

> Atlas push snapshots (`PUT|GET /api/v1/open/atlas/snapshots/:kind?tenant=<cust_id>`): the body
> is opaque bytes chosen by Atlas's push service; Center stores it under
> `<artifact_dir>/atlas-snapshots/<tenant>/<kind>.snapshot` with a `.meta.json` sidecar, is
> idempotent by `sha256`, and `GET` answers with `ETag` (`If-None-Match` → `304`). Accepted
> credentials: `admin` or `api` role (and the break-glass admin token).

### Platform-facing (internal)

Platform-service routes under `/api/v1/open/atlas/**` are served on the **open listener**
(`server.open_addr`) by default, and may optionally be split onto a dedicated listener with
`server.internal_addr` / `WARP_INSIGHT_CENTER_INTERNAL_ADDR`. They are never exposed on the
gateway, admin, or single-listener (combined) face. First-phase authentication reuses the
admin / api bearer credentials.

| Method | Path | Credential |
| --- | --- | --- |
| `PUT` / `GET` | `/api/v1/open/atlas/snapshots/:kind?tenant=<cust_id>` | admin or api bearer (Atlas push snapshots) |

### Open-facing (third-party)

Mounted on a **separate listener** (`server.open_addr`), never on the gateway or admin face,
and never on the single-listener (combined) face. Configured via `server.open_addr` /
`server.open_public_url` (or `WARP_INSIGHT_CENTER_OPEN_ADDR` / `_OPEN_PUBLIC_URL`).

Authenticated by a `wist-cred` Bearer token with `roles = ["api"]` (legacy name
`investigation:run` is still accepted). Object-level authorization is **not** applied
(decided 2026-12-10): `resources` is carried but ignored — the role alone grants access to the
whole fleet. To narrow access, do not issue the `api` role.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/v1/open/agents?customer_id=&gateway_id=&limit=` | Discover managed agents (archived gateways excluded; `limit` defaults to 200 / max 1000, `truncated` flags a cut-off result). |
| `GET` | `/api/v1/open/capabilities` | The platform's investigation topics (global). |
| `GET` | `/api/v1/open/investigation-grants?customer_id=&host_ip=` | Resolve a host by customer + IP and return granted topics / capabilities / usable topics. |
| `POST` | `/api/v1/open/investigations` | Dispatch one investigation. Requires `Idempotency-Key`. Body: `{ customer_id, host_ip, topic, external_ref? }`. Returns `202 { command_id, evidence: { service: "wist-field", cmd_id } }`. With `?dry_run=true` it validates auth / idempotency key / topic / addressing / gwlinkd version and returns a `202 { dry_run: true, state: "validated", … }` receipt **without writing a command or enqueuing**. |
| `GET` | `/api/v1/open/investigations/:command_id` | Dispatch receipt (`target`) + agent-reported task state. |
| `GET` | `/api/v1/open/openapi.json` | Public OpenAPI 3.1 document (no token) for client generation / parameter checks. |

The launch body has **exactly one shape**: `customer_id`, `host_ip` and `topic` are required.
There is no `target` wrapper, no `agent_id` addressing and no topic-parameter map — the open face
only serves callers that know a tenant and a host IP. Addressing an agent by id is an internal
action (`POST /api/v1/admin/gateways/:gw/agents/:agent/investigations`).

Reports are **not** proxied by the center: the agent writes them to `wist-field` (evidence store,
keyed by `command_id`). A credential without the role gets `403 investigation_role_required`;
`investigation_scope_denied` is never returned since 0.42 (the code stays reserved for callers
that already branch on it).

The console page **接口可用性** (`/interfaces`) reads `GET /api/v1/admin/open-api`: the center
self-probes the open listener (loopback), checks the public TLS certificate by hostname (system
trust chain + leaf expiry), and returns its OpenAPI 3.1 document. Its **执行自检** additionally
calls `POST /api/v1/admin/open-api/exe` to exercise the read paths and the `dry_run` write path
from the center itself.

Contract: `wist-design/doc/design/center/open-investigation-api.md`.

### Unauthenticated

These check no credential:

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/v1/gateway/initialization-status` | Reports whether an instance is initialized, keyed only by `instance_id`. |
| `GET` | `/api/v1/releases/artifact/:component/:version/:filename` | Serves files directly from `WARP_INSIGHT_CENTER_ARTIFACT_DIR`. |
| `GET` | `/api/v1/interfaces/openapi.json` / `/api/v1/interfaces/llms.txt` | Public AI-readable OpenAPI 3.1 JSON / Markdown overview of every API face (gateway / internal / open). |

`OPTIONS /api/v1/gateway/link-upstream` is also open, as CORS preflight.

## Repository layout

```
src/
  api/       # router, gateway-facing and admin-facing handlers, auth, rate limiting
  config.rs  # CenterConfig: config file + environment variables
  infra/     # store (PostgreSQL / JSON file), S3 artifacts, secrets, VictoriaMetrics
examples/    # example wist-center.toml configs
```

HTTP contract types (commands, responses, view models) come from
[`wist-control`](https://github.com/dayu-sec/wist-control); this crate adds the router, the store
and the handlers on top.

## Design docs

- [`docs/design/gateway-instance-states.md`](docs/design/gateway-instance-states.md) — how a gateway instance's state is modeled: lifecycle stage, reachability, health, quarantine and archive.
- [`docs/design/gateway-identity-model.md`](docs/design/gateway-identity-model.md) — pending proposal: subject anchor + multiple short-lived credentials.

## Related repositories

- [`wist-gateway`](https://github.com/dayu-sec/wist-gateway) — the per-fleet gateway that registers with the center.
- [`wist-center-web`](https://github.com/dayu-sec/wist-center-web) — the admin web frontend.
- [`wist-agentd`](https://github.com/dayu-sec/wist-agentd) — the edge agent.
- [`wist-control`](https://github.com/dayu-sec/wist-control) — the Control domain model.

## License

[Apache-2.0](LICENSE)

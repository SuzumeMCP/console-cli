<p align="center">
  <img src="https://raw.githubusercontent.com/SuzumeMCP/.github/main/assets/suzumemcp-banner.png" width="100%" alt="SuzumeMCP" />
</p>

# console-cli

<p align="center"><b>⌨️ console-cli — suzumectl, the GUI-free administrator CLI for SuzumeMCP Server</b></p>

<p align="center">
  <a href="https://suzumemcp.dttjp.com">🌐 Official site</a> ・
  <a href="https://github.com/SuzumeMCP">♡ GitHub Organization</a> ・
  <a href="https://github.com/SuzumeMCP/suzumemcp/releases">🎁 Releases</a> ・
  <a href="https://github.com/SuzumeMCP/nodes">🧩 Nodes</a>
</p>

<p align="center">
  <b>English</b> ・ <a href="README.ja.md">日本語</a>
</p>

> ⌨️ **console-cli** is the home of **`suzumectl`**, the **GUI-free administrator CLI** for SuzumeMCP Server. One repository builds for every OS by cross-compilation, with zero GUI dependencies, so a server can be administered from a terminal or over SSH without a browser.

## ✨ Features

- 🚫🖥️ **Zero GUI dependencies** — `suzumectl` is a single static command-line binary; one repository cross-compiles for every supported OS.
- 📦 **Zero external dependencies (Go standard library only)** — `go.mod` has no external modules (CI checks that `go list -m all` lists only this module).
- 🔌 **Local administration over a Unix socket** — talks to the Server only through `/run/suzumemcp/console.sock` (mode `0600`, owner `suzumemcp`); the Server checks `SO_PEERCRED` and accepts only the service OS user (`suzumemcp`) or root.
- 🆘 **SSH recovery** — `suzumectl admin recover` restores an administrator whose MFA is lost, revoking every existing session and refresh token and recording the recovery in the audit log.
- 🧭 **Always two-step OAuth approval** — `suzumectl oauth code approve|deny` and `suzumectl oauth dcr pending | approve <client_id> | deny <client_id>` handle 8-digit code decisions and DCR client review from a local terminal.
- 🔐 **Device-key authentication (RFC 9421 default + DPoP)** — per-request ECDSA P-256 signatures for the Console API (RFC 9421 `ecdsa-p256-sha256`, `tag: "suzume-console"`, or DPoP `ES256`). No TCP listener is opened.
- 📊 **Console API operations** — `overview`, `nodes`, `pairing`, `approvals`, `jobs`, `activity`, `audit`, `logs` and `credentials` over signed HTTP requests; `--json` prints the server JSON as-is.
- 📡 **Remote management via SSH** — administration from another machine goes through SSH only; OpenSSH is executed directly and only whitelisted management commands may run remotely.
- 🗺️ **Version check** — `suzumectl meta` reads the Server's API version and features (`GET /api/v0/meta`: `api_version`, `features`).

## 🚀 Build

Go **1.27** or newer is required. There are no external dependencies.

```sh
# For the local OS
CGO_ENABLED=0 go build -o suzumectl ./cmd/suzumectl

# Embed version metadata
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=v0.1.0 -X main.commit=$(git rev-parse HEAD)" \
  -o suzumectl ./cmd/suzumectl

# Cross-compile example (linux/amd64, linux/arm64, darwin/arm64, windows/amd64)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/suzumectl
```

Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds the four targets (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`), packages `suzumectl_<tag>_<os>_<arch>.tar.gz` / `.zip`, generates `SHA256SUMS`, and attaches everything to a GitHub Release.

## 📖 Usage

### Basics

```
suzumectl [global flags] <command> [arguments]
```

- Global flags may appear before or after the subcommand. Both `--name value` and `--name=value` are accepted; `--` ends flag parsing.
- `suzumectl help` prints every command, flag, and the exit-code contract. `suzumectl version [--json]` prints version, commit, Go version and OS/arch.

**Global flags**

| Flag | Environment | Description |
| :--- | :--- | :--- |
| `--socket PATH` | `SUZUMECTL_SOCKET` | Local Console socket path (default `/run/suzumemcp/console.sock`) |
| `--server URL` | `SUZUMECTL_SERVER` | Server base URL (required by `meta` and the signed Console API commands) |
| `--config PATH` | `SUZUMECTL_CONFIG` | Configuration file path (reserved for future use; no behavioural effect today) |
| `--json` | — | Machine-readable JSON; errors go to stderr as `{"error":{code,http_status,retryable,detail,hint}}` |
| `--yes` | — | Skip the interactive confirmation of a management action (TOTP prompts are never skipped) |
| `--key NAME` | — | Signing device key (local name, `key_id`, server id, or `jkt`) |
| `--key-dir PATH` | — | Local device key directory (default `<UserConfigDir>/suzumectl/keys`; mode `0700` required) |
| `-h`, `--help` | — | Print help and exit 0 |

**Exit codes**

| Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | General failure (server error, malformed response, …) |
| `2` | Invalid arguments or usage (including confirmation required without `--yes` on non-interactive stdin, and TOTP on a non-TTY) |
| `3` | Authentication or permission denied (HTTP 401 / 403) |
| `4` | Connection failed, socket missing, timeout, or `ssh` unavailable |
| `5` | Canceled (interactive confirmation declined) |

### Server discovery

```sh
suzumectl meta --server https://suzumemcp.example.com
suzumectl meta --server https://suzumemcp.example.com --json
```

Fetches `GET <server>/api/v0/meta` and prints `api_version`, profiles, features and limits. `--server` must be `https://` (plaintext `http://` is allowed only for loopback: `127.0.0.1`, `::1`, `localhost`). To trust a self-signed test CA, pass it to Go's standard TLS client through `SSL_CERT_FILE` (TLS verification is never disabled in production code).

### Local administration (`console.sock`)

Run on the Server host, or on the server over SSH.

```sh
# Revoke every session and refresh token of an administrator (MFA-loss recovery)
suzumectl admin recover <principal_id> --socket /run/suzumemcp/console.sock --yes
suzumectl admin recover --principal <principal_id> --yes

# Approve / deny an 8-digit OAuth code (confirmation unless --yes)
suzumectl oauth code approve 12345678 --yes
suzumectl oauth code approve 12345678 --acknowledge-redirect-host
suzumectl oauth code deny 12345678 --yes --reason "unknown client"

# Dynamic Client Registration (DCR): pending list, approve, deny
suzumectl oauth dcr pending
suzumectl oauth dcr approve <client_id> --yes
suzumectl oauth dcr deny <client_id> --yes --reason "not trusted"
```

- `admin recover` takes `<principal_id>` either positionally or via `--principal` (not both). It revokes existing sessions and refresh tokens and records `recovery_via_cli` in the audit log.
- `--acknowledge-redirect-host` on `oauth code approve` explicitly acknowledges the redirect-host phishing warning. `--principal <id>` attributes the decision; `--reason` is available for denials.
- Destructive actions require `yes` / `y` on an interactive terminal unless `--yes` is given. A non-interactive run without `--yes` fails closed **before any network request** with exit 2; declining the prompt exits 5.

### Device keys

```sh
# Generate (--alg rfc9421 is the default; dpop is ES256)
suzumectl key generate --alg rfc9421 --label "laptop rfc9421"
suzumectl key generate --alg dpop --label "laptop dpop"
suzumectl key generate --key-dir ~/.config/suzumectl/keys --json

# List, inspect, delete
suzumectl key list
suzumectl key show <name-or-key-id> --json
suzumectl key delete <name-or-key-id> --yes

# Register a device key (authenticated by an already registered key + TOTP reauth)
suzumectl key register --server https://suzumemcp.example.com \
  --key <new-key> --auth-key <registered-key> --label "new dpop key"
```

- Private keys live at `<key-dir>/<name>/private_key.pem` (mode `0600`) inside a `0700` directory and are never printed to stdout, stderr, errors, or JSON. Passing an explicit `--key-dir` whose mode is not `0700` fails closed.
- For the **first key** no registered key can authenticate yet, so `key register` prints the registration instructions and the `{"label","alg","public_key"}` body for `POST /console/v0/auth/device-keys` (`registered:false`). Register it once from an authenticated Web Console session or an administrative path that can call that endpoint with a single-use `keys.manage` reauth token (`target_id: "new"`).
- For the second and later keys, `key register` performs `POST /console/v0/auth/reauth` (`action_scope: keys.manage`, `target_id: "new"`, TOTP) and then `POST /console/v0/auth/device-keys`. The TOTP code is read with **terminal echo disabled** and never logged.
- Key references match the local name, `key_id`, server id (`dk_...`), or `jkt`; ambiguous references exit 2.

### Auth status and credentials

```sh
# Verify per-request authentication
suzumectl auth status --server https://suzumemcp.example.com --key <name>

# List credentials (WebAuthn / TOTP / device keys)
suzumectl credentials list --server https://suzumemcp.example.com --key <name>
suzumectl credentials list --server https://suzumemcp.example.com --key <name> --json

# Disable (revoke) / delete a credential — requires TOTP reauth (admin.credential.manage)
suzumectl credentials revoke <credential_id> --server https://suzumemcp.example.com --key <name> --yes
suzumectl credentials delete <credential_id> --server https://suzumemcp.example.com --key <name> --yes
```

- `auth status` sends a freshly signed `GET /console/v0/auth/me` on every call and reports `principal`, `auth_method` (`device_key_rfc9421` or `device_key_dpop`) and `key_id`. It creates no session and no cookie.
- `credentials revoke` calls `POST /console/v0/auth/credentials/{id}/disable`; `delete` calls `DELETE /console/v0/auth/credentials/{id}`. Both run confirmation → TOTP input → `POST /console/v0/auth/reauth` (`admin.credential.manage`, `target_id=<id>`) → the action. Non-interactive without `--yes` exits 2 before TOTP input or any request.

### Console API operations

Signed reads of the Console API. Output is formatted for humans; `--json` prints the server JSON as-is (unknown fields preserved, control characters sanitized).

```sh
S=https://suzumemcp.example.com
K="--key <name>"

suzumectl overview --server $S $K
suzumectl nodes list --server $S $K [--all] [--group-id <id>]
suzumectl nodes get <node-id> --server $S $K

suzumectl pairing list --server $S $K [--status <status>]
suzumectl pairing approve <id> --code <8-char Crockford Base32> --server $S $K
suzumectl pairing deny <id> --server $S $K

suzumectl approvals list --server $S $K [--status <status>]
suzumectl approvals get <id> --server $S $K
suzumectl approvals approve <id> [--reason <text>] --server $S $K
suzumectl approvals deny <id> [--reason <text>] --server $S $K

suzumectl jobs list --server $S $K [--limit N] [--state <s>] [--node-id <id>] [--principal-id <id>]
suzumectl jobs get <id> --server $S $K

suzumectl activity list --server $S $K [--actor-id <id>] [--action <s>] [--outcome <s>] \
  [--since <unix>] [--until <unix>] [--before-id <n>] [--limit <n>]

suzumectl audit list --server $S $K [--actor-type <t>] [--actor-id <id>] [--action <s>] \
  [--target-type <t>] [--target-id <id>] [--outcome <s>] [--request-id <id>] \
  [--since <unix>] [--until <unix>] [--before-id <n>] [--limit <n>]

suzumectl logs tail --server $S $K [--source job|node] [--node-id <id>] [--job-id <id>] \
  [--since <unix>] [--until <unix>] [--limit <n>]
```

| Command | Endpoint |
| :--- | :--- |
| `overview` | `GET /console/v0/overview` |
| `nodes list` / `nodes get` | `GET /console/v0/nodes` / `GET /console/v0/nodes/{id}` |
| `pairing list` / `approve` / `deny` | `GET /console/v0/nodes/pairings` / `POST /console/v0/nodes/pairings/{id}/decision` |
| `approvals list` / `get` / `approve` / `deny` | `GET /console/v0/approvals` and `/{id}` / `POST /console/v0/approvals/{id}/decision` |
| `jobs list` / `jobs get` | `GET /console/v0/jobs` / `GET /console/v0/jobs/{id}` |
| `activity list` | `GET /console/v0/activity` |
| `audit list` | `GET /console/v0/audit` |
| `logs tail` | `GET /console/v0/logs` |
| `credentials revoke` / `delete` | `POST /console/v0/auth/credentials/{id}/disable` / `DELETE /console/v0/auth/credentials/{id}` |

- Commands that embed an id in the path validate it before sending (rejecting empty, `..`, `/`, `\`, control characters, invalid UTF-8, over 256 bytes without echoing the rejected value), then `url.PathEscape` it while keeping the RFC 9421 `@path` component free of double-encoding.
- `pairing approve` validates `--code` as 8 characters of Crockford Base32. `--limit` must be an integer in `1..500` for `jobs list`, `activity list` and `audit list`; for `logs tail` the client validates only that it is a positive integer and the server clamps it to 500. `--since`, `--until`, `--before-id` take non-negative integers.
- `pairing` and `approvals` decisions require no reauth (matching the server); only `credentials revoke|delete` require TOTP reauth.

### Remote management over SSH

```sh
suzumectl ssh <user@host> [--port <n>] [--identity <file>] [--remote-bin <path>] [--] <remote-args...>
```

Examples:

```sh
suzumectl ssh admin@suzumemcp.example.com version
suzumectl ssh admin@suzumemcp.example.com admin recover <principal_id> --yes
suzumectl ssh admin@suzumemcp.example.com oauth dcr pending
suzumectl ssh admin@suzumemcp.example.com oauth code approve 12345678 --yes
suzumectl ssh admin@suzumemcp.example.com --port 2222 --identity ~/.ssh/id_ed25519 -- admin recover <principal_id>
```

- No local shell is involved: the `ssh` binary is resolved and executed with a fixed argv array, with `--` before the destination; destinations starting with `-` are rejected (prevents `-oProxyCommand=...` style option injection).
- The only remote commands allowed are **`version`, `admin recover`, `oauth code approve|deny`, `oauth dcr pending|approve|deny`** (anything else is rejected locally before execution). The remote binary and every argument are individually POSIX single-quoted.
- `--port` is a decimal integer 1..65535. `--identity` is checked with `os.Stat` for existence and non-directory only (contents are never read). `--remote-bin` defaults to `suzumectl`.
- OpenSSH options such as `StrictHostKeyChecking` and `BatchMode` are never injected; your `~/.ssh/config` is respected. Put remote arguments that start with `-` after `--`.
- Exit 4 when `ssh` is not found; exit 1 when the remote command fails.

### TOTP and secrets handling

- TOTP codes are accepted only from an interactive terminal with echo disabled; non-TTY stdin fails with exit 2 and the code is never echoed in errors.
- Reauth tokens are single-use, bound to the target id, and never printed, logged, or included in errors.

## 🛡️ Security design

- **Zero external dependencies** — standard library only. CI compares `go list -m all` and rejects any module dependency.
- **Fail-closed URL guard** — `--server` must be `https://` (plaintext `http://` only for loopback); embedded credentials (`user:pass@`), queries and fragments are rejected. No proxy environment variables are used; TLS 1.2 minimum, 15 s timeout, 1 MiB response limit; redirects allow only one same-origin hop and reject `https → http` downgrades and cross-origin targets.
- **RFC 9421 (default)** — ECDSA P-256 `ecdsa-p256-sha256`, `tag="suzume-console"`, covering `@method`, `@authority`, `@path` (plus `@query` when present, `content-digest` for a body, and `authorization` when present). Signatures are raw `r||s` (64 bytes) with a fresh ≥16-byte `nonce` and `created` (±60 s) on every request.
- **DPoP (RFC 9449)** — `typ: dpop+jwt`, `alg: ES256`, public P-256 JWK only (no private parameters), fresh `jti` per proof, `htm`/`htu`/`iat` (±60 s). On `401 CO_AUT208` with `DPoP-Nonce`, the client automatically retries **once** with a fresh `jti` and the server nonce.
- **No cookies** — `suzumectl` never sends a `Cookie` header and never mixes RFC 9421 with DPoP in one request (the server refuses mixed authentication with `400 SV_REQ102`).
- **Device-key protection** — private keys are `0600` in `0700` directories. Loose permissions or symbolic links are refused fail-closed. Private key material is never printed to stdout, stderr, errors or JSON.
- **Non-echo TOTP** — TTY only, echo disabled; values are never logged, echoed, or embedded in errors.
- **Fail-closed confirmation** — destructive actions (`admin recover`, `oauth code`, `oauth dcr approve|deny`, `key delete`, `credentials revoke|delete`) require an interactive confirmation unless `--yes` is passed; non-interactive runs without `--yes` stop with exit 2 before any network request.
- **SSH option-injection defenses** — no local shell, fixed argv, `--` before the destination, rejection of destinations starting with `-`, rejection of control/metacharacters, a strict remote command whitelist, and individual single-quoting of every remote argument.
- **Output sanitization** — dynamic values in human output are control-character escaped; `--json` also sanitizes control characters while preserving unknown fields.
- **Exit codes 0/1/2/3/4/5** — success, general failure, usage error, authentication/permission error, unavailable, canceled.

> ⚠️ TLS verification is never disabled in production code. For self-signed CA test environments, pass the CA to Go's standard TLS client via `SSL_CERT_FILE=<ca.pem>`.

## 🧪 Live E2E verification

See [`docs/live-e2e.md`](docs/live-e2e.md) for the procedure and results of the end-to-end run against the real `SuzumeMCP/server` binary (`init` → `serve`, self-signed HTTPS) and the real `suzumectl` binary. The helper script is [`scripts/live-e2e/suzumectl_live_e2e.py`](scripts/live-e2e/suzumectl_live_e2e.py).

## 🧩 Companion consoles

- 🫧 [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web) — administrator WebUI / PWA for the Console Profile.
- 🖥️ [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) — the catalog of SuzumeMCP administrative consoles.

## 🎁 Releases

- Integrated **Stable** and **PreRelease** builds of SuzumeMCP are published from [`SuzumeMCP/suzumemcp` Releases](https://github.com/SuzumeMCP/suzumemcp/releases).
- Individual component builds are published as Releases of this repository. Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds the four `CGO_ENABLED=0` targets and attaches the archives plus `SHA256SUMS`.

## 🔗 Related repositories

- 🖥️ Server: [`SuzumeMCP/server`](https://github.com/SuzumeMCP/server)
- 🫧 WebUI: [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web)
- 🎛️ Consoles catalog: [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles)
- 🧩 Nodes: [`SuzumeMCP/nodes`](https://github.com/SuzumeMCP/nodes)
- 🏠 Umbrella: [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp)
---

## 🐦 About SuzumeMCP

**SuzumeMCP** is an open-source, self-hosted MCP (Model Context Protocol) ecosystem — *MCP, from any device.* It brings together a single **Server**, the outbound-only **Suzume Node Protocol** (`v0.2.0`), the administrative **consoles**, and a catalog of **Nodes** that let any device or service join a Server safely.

### 🏠 Repositories

| Repository | Role |
| :--- | :--- |
| [`SuzumeMCP/.github`](https://github.com/SuzumeMCP/.github) | Organization profile and shared community health files (Issue / PR templates, security policy, contribution guide) |
| [`SuzumeMCP/server`](https://github.com/SuzumeMCP/server) | SuzumeMCP Server — Go engine, four Profiles (MCP / Console / API / Board), and the specifications in `docs/` |
| [`SuzumeMCP/suzume-node-protocol`](https://github.com/SuzumeMCP/suzume-node-protocol) | Official Suzume Node Protocol specification and machine-readable schema bundle (`v0.2.0`) |
| [`SuzumeMCP/nodes`](https://github.com/SuzumeMCP/nodes) | Catalog registry of official and community Nodes (`registry.json`) |
| [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) | Catalog of the administrative consoles — `console-web` and `console-cli` |
| [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web) | Administrator WebUI / PWA (Console Profile) |
| [`SuzumeMCP/console-cli`](https://github.com/SuzumeMCP/console-cli) | `suzumectl` — GUI-free administrator CLI with cross-OS builds |
| [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp) | Umbrella repository: overview, release & distribution architecture, and integrated Stable / PreRelease releases |
| [`SuzumeMCP/suzumemcp.github.io`](https://github.com/SuzumeMCP/suzumemcp.github.io) | Landing page, documentation site, and auto-update JSON (`/update/stable.json`, `/update/prerelease.json`) |
| [`SuzumeMCP/apt`](https://github.com/SuzumeMCP/apt) | APT repository metadata and public key for Debian / Ubuntu (`/apt/`) |
| [`SuzumeMCP/rpm`](https://github.com/SuzumeMCP/rpm) | DNF/RPM repository metadata and public key for Fedora / RHEL (`/rpm/`) |

### 🌐 Distribution & documents

- Official site: <https://suzumemcp.dttjp.com> · Organization: <https://github.com/SuzumeMCP>
- Releases: <https://github.com/SuzumeMCP/suzumemcp/releases>
- Auto-update JSON: `https://suzumemcp.dttjp.com/update/stable.json`, `https://suzumemcp.dttjp.com/update/prerelease.json`
- Package repositories: `https://suzumemcp.dttjp.com/apt/` (APT) · `https://suzumemcp.dttjp.com/rpm/` (DNF/RPM)
- Shared conventions: [`REPOSITORY_LAYOUT.md`](https://github.com/SuzumeMCP/.github/blob/main/docs/REPOSITORY_LAYOUT.md) · [`CONVENTIONS.md`](https://github.com/SuzumeMCP/.github/blob/main/docs/CONVENTIONS.md)

### 🤝 Contributing

- [Contributing guide](https://github.com/SuzumeMCP/.github/blob/main/CONTRIBUTING.md) (Apache License 2.0 + DCO sign-off)
- [Support](https://github.com/SuzumeMCP/.github/blob/main/SUPPORT.md) · [Security policy](https://github.com/SuzumeMCP/.github/blob/main/SECURITY.md) · [Code of Conduct](https://github.com/SuzumeMCP/.github/blob/main/CODE_OF_CONDUCT.md)

## 🐤 Self-hosted only

SuzumeMCP is **self-hosted software**. There is **no official cloud, hosted, or managed SaaS edition** of SuzumeMCP, and the SuzumeMCP Organization does not operate or endorse any third-party hosted service that uses the SuzumeMCP name.

- ✅ Running SuzumeMCP on your own servers, modifying it, embedding it in your own products, or offering it to your own customers or employees is welcome under the Apache License 2.0 — including use by reputable companies.
- ⚠️ If you run a service based on SuzumeMCP, do not present it as an official SuzumeMCP service or imply endorsement, partnership, or affiliation.
- 🚫 Under **Apache License 2.0 Section 6**, the "SuzumeMCP" name, wordmark, and logos may not be used in the name, domain, or branding of a hosted service, or in claims of official endorsement / affiliation, without prior written permission. See [TRADEMARK.md](https://github.com/SuzumeMCP/.github/blob/main/TRADEMARK.md) and [NOTICE](NOTICE).

## 📜 License

**Apache License 2.0** — Copyright 2026 SuzumeMCP Contributors. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

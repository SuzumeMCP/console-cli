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
- 🔌 **Local administration over a Unix socket** — talks to the Server only through `/run/suzumemcp/console.sock` (mode `0600`, owner `suzumemcp`); the Server checks `SO_PEERCRED` and accepts only the service OS user (`suzumemcp`) or root.
- 🆘 **SSH recovery** — `suzumectl admin recover` restores an administrator whose MFA is lost, revoking every existing session and refresh token and recording the recovery in the audit log.
- 🧭 **Always two-step OAuth approval** — `suzumectl oauth code approve` and `suzumectl oauth dcr pending | approve <client_id> | deny <client_id>` handle 8-digit code decisions and DCR client review from a local terminal.
- 📱 **Future native apps & version check** — Android / iOS native apps are planned; the CLI checks the Server's API version and features (`GET /api/v0/meta`: `api_version`, `features`) on connect.
- 🔐 **Device-key authentication** — ECDSA P-256 (`ecdsa-p256-sha256` RFC 9421 with `tag: "suzume-console"`, and DPoP `ES256`) for remote administration over SSH; no TCP listener is opened.
- 📡 **Remote management via SSH** — administration from another machine goes through SSH only, restricted to server administrators.

## 🧩 Companion consoles

- 🫧 [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web) — administrator WebUI / PWA for the Console Profile.
- 🖥️ [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) — the catalog of SuzumeMCP administrative consoles.

## 🎁 Releases

- Integrated **Stable** and **PreRelease** builds of SuzumeMCP are published from [`SuzumeMCP/suzumemcp` Releases](https://github.com/SuzumeMCP/suzumemcp/releases).
- Individual component builds are published as Releases of this repository.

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
- Package repositories: `https://suzumemcp.dttjp.com/apt/` (APT), `https://suzumemcp.dttjp.com/rpm/` (DNF/RPM)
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

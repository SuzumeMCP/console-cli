<p align="center">
  <img src="https://raw.githubusercontent.com/SuzumeMCP/.github/main/assets/suzumemcp-banner.png" width="100%" alt="SuzumeMCP" />
</p>

# console-cli

<p align="center"><b>⌨️ console-cli — suzumectl：SuzumeMCP Server の GUI 依存ゼロ管理者 CLI</b></p>

<p align="center">
  <a href="https://suzumemcp.dttjp.com">🌐 公式サイト</a> ・
  <a href="https://github.com/SuzumeMCP">♡ GitHub Organization</a> ・
  <a href="https://github.com/SuzumeMCP/suzumemcp/releases">🎁 Releases</a> ・
  <a href="https://github.com/SuzumeMCP/nodes">🧩 Nodes</a>
</p>

<p align="center">
  <a href="README.md">English</a> ・ <b>日本語</b>
</p>

> ⌨️ **console-cli** は SuzumeMCP Server の **GUI 依存ゼロ管理者 CLI「`suzumectl`」** のリポジトリです。1 つのリポジトリをクロスコンパイルして全 OS 向けにビルドでき、GUI に依存しないため、ブラウザなしでターミナルや SSH からサーバーを管理できます。

## ✨ 特徴

- 🚫🖥️ **GUI 依存ゼロ** — `suzumectl` は単体のコマンドラインバイナリ。1 リポジトリのクロスコンパイルで対応する全 OS 向けにビルドします。
- 📦 **外部依存 0（Go 標準ライブラリのみ）** — `go.mod` に外部モジュールはありません（CI で `go list -m all` が自モジュールのみであることを検査）。
- 🔌 **Unix ソケットによるローカル管理** — Server とは `/run/suzumemcp/console.sock`（mode `0600`・owner `suzumemcp`）のみで通信し、Server 側は `SO_PEERCRED` でサービス OS ユーザー（`suzumemcp`）または root に限定します。
- 🆘 **SSH 復旧** — `suzumectl admin recover` で MFA を紛失した管理者を復旧し、既存の全セッションと Refresh Token を失効させて監査ログに記録します。
- 🧭 **常時 2 ステップの OAuth 承認** — `suzumectl oauth code approve|deny` と `suzumectl oauth dcr pending | approve <client_id> | deny <client_id>` で、8 桁コードの決裁と DCR クライアントの確認をローカル端末から行えます。
- 🔐 **端末鍵認証（RFC 9421 既定 ＋ DPoP）** — ECDSA P-256 の端末鍵で Console API を毎リクエスト署名します（RFC 9421 `ecdsa-p256-sha256`・`tag: "suzume-console"`、または DPoP `ES256`）。TCP の待ち受けポートは開きません。
- 📊 **Console API 操作** — `overview`・`nodes`・`pairing`・`approvals`・`jobs`・`activity`・`audit`・`logs`・`credentials` を署名付き HTTP リクエストで操作します。`--json` でサーバー JSON をそのまま取得できます。
- 📡 **SSH 経由のリモート管理** — 別端末からの管理は SSH のみ。OpenSSH を直接実行し、許可された管理コマンドだけをリモートで実行します。
- 🗺️ **版確認** — 接続時に Server の API 版・機能（`GET /api/v0/meta` の `api_version`・`features`）を `suzumectl meta` で確認できます。

## 🚀 ビルド

Go **1.27** 以降が必要です。外部依存はありません。

```sh
# 手元の OS 向け
CGO_ENABLED=0 go build -o suzumectl ./cmd/suzumectl

# バージョン情報を埋め込む
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=v0.1.0 -X main.commit=$(git rev-parse HEAD)" \
  -o suzumectl ./cmd/suzumectl

# クロスコンパイル例（linux/amd64・linux/arm64・darwin/arm64・windows/amd64）
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/suzumectl
```

`v*` タグを push すると `.github/workflows/release.yml` が 4 ターゲット（`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`）をビルドし、`suzumectl_<tag>_<os>_<arch>.tar.gz` / `.zip` と `SHA256SUMS` を GitHub Release に添付します。

## 📖 使い方

### 基本

```
suzumectl [グローバルフラグ] <コマンド> [引数]
```

- グローバルフラグはコマンドの前後どちらにも置けます。`--name value` と `--name=value` の両方を受け付け、`--` でフラグ解析を終了します。
- `suzumectl help` に全コマンド・全フラグ・終了コードの一覧が出ます。`suzumectl version [--json]` は版・コミット・Go 版・OS/arch を表示します。

**グローバルフラグ**

| フラグ | 環境変数 | 説明 |
| :--- | :--- | :--- |
| `--socket PATH` | `SUZUMECTL_SOCKET` | ローカル Console ソケットのパス（既定 `/run/suzumemcp/console.sock`） |
| `--server URL` | `SUZUMECTL_SERVER` | Server のベース URL（`meta` と署名付き Console API コマンドで必須） |
| `--config PATH` | `SUZUMECTL_CONFIG` | 設定ファイルパス（現状は将来用に予約。動作には影響しません） |
| `--json` | — | 機械可読 JSON を出力。エラー時は stderr に `{"error":{code,http_status,retryable,detail,hint}}` |
| `--yes` | — | 管理操作の対話確認をスキップ（破壊的操作で必須の TOTP 入力は省略しません） |
| `--key NAME` | — | 署名に使う端末鍵（ローカル名・`key_id`・サーバー ID・`jkt` のいずれか） |
| `--key-dir PATH` | — | 端末鍵の保存先（既定 `<UserConfigDir>/suzumectl/keys`。mode `0700` 必須） |
| `-h`, `--help` | — | ヘルプを表示して終了 0 |

**終了コード**

| コード | 意味 |
| :--- | :--- |
| `0` | 成功 |
| `1` | 一般エラー（サーバーエラー・応答不正など） |
| `2` | 引数・使い方の誤り（非対話で `--yes` なしの確認要求・TOTP 非 TTY を含む） |
| `3` | 認証・権限エラー（HTTP 401 / 403） |
| `4` | 接続失敗・ソケット不在・タイムアウト・`ssh` 不在 |
| `5` | キャンセル（対話確認で拒否） |

### 接続確認

```sh
suzumectl meta --server https://suzumemcp.example.com
suzumectl meta --server https://suzumemcp.example.com --json
```

`GET <server>/api/v0/meta` を取得し、`api_version`・profiles・features・limits を表示します。`--server` は `https://` 必須（ループバック `127.0.0.1`・`::1`・`localhost` のみ `http://` 可）。テスト用の自己署名 CA は `SSL_CERT_FILE` 環境変数で Go 標準の TLS クライアントに渡します（TLS 検証を無効化する設定は使っていません）。

### ローカル管理（`console.sock`）

Server と同じホスト、または SSH 越しのサーバー上で実行します。

```sh
# 管理者のセッション・Refresh Token を全失効（MFA 紛失時の復旧）
suzumectl admin recover <principal_id> --socket /run/suzumemcp/console.sock --yes
suzumectl admin recover --principal <principal_id> --yes

# OAuth 8 桁コードの承認 / 拒否（いずれも確認あり。--yes で省略）
suzumectl oauth code approve 12345678 --yes
suzumectl oauth code approve 12345678 --acknowledge-redirect-host
suzumectl oauth code deny 12345678 --yes --reason "unknown client"

# 動的クライアント登録（DCR）の確認と承認 / 拒否
suzumectl oauth dcr pending
suzumectl oauth dcr approve <client_id> --yes
suzumectl oauth dcr deny <client_id> --yes --reason "not trusted"
```

- `admin recover` は `<principal_id>` を位置引数か `--principal` のどちらか一方で受け取ります。既存セッション・Refresh Token を失効させ、監査ログに `recovery_via_cli` を残します。
- `oauth code approve` の `--acknowledge-redirect-host` はリダイレクトホストのフィッシング警告を明示的に了承する場合だけ付けます。`oauth code` には `--principal <id>` で帰属を、`--reason` は拒否時に指定できます。
- 破壊的操作は `--yes` がない限り対話端末で `yes` / `y` の入力が必須です。非対話（パイプ・CI）で `--yes` なしは**通信前に** exit 2 で停止し、対話で拒否すると exit 5 になります。

### 端末鍵の管理

```sh
# 生成（--alg rfc9421 が既定。dpop は ES256）
suzumectl key generate --alg rfc9421 --label "laptop rfc9421"
suzumectl key generate --alg dpop --label "laptop dpop"
suzumectl key generate --key-dir ~/.config/suzumectl/keys --json

# 一覧・詳細・削除
suzumectl key list
suzumectl key show <name-or-key-id> --json
suzumectl key delete <name-or-key-id> --yes

# 端末鍵の登録（既に登録済みの端末鍵で認証し、TOTP reauth 付きで新しい鍵を登録）
suzumectl key register --server https://suzumemcp.example.com \
  --key <new-key> --auth-key <registered-key> --label "new dpop key"
```

- 秘密鍵は `<key-dir>/<name>/private_key.pem`（mode `0600`）、鍵ディレクトリは `0700` で保存され、秘密鍵が stdout・stderr・エラー・JSON に出ることはありません。`--key-dir` を明示する場合、そのディレクトリが `0700` でないと生成は fail-closed で拒否されます。
- **最初の 1 本**は認証に使える登録済み鍵がないため、`key register` は登録手順と `POST /console/v0/auth/device-keys` に送る `{"label","alg","public_key"}` を表示します（`registered:false`）。ブラウザの Console セッション、または `POST /console/v0/auth/device-keys` を呼べる管理経路から、`keys.manage`（`target_id: "new"`）の単発 reauth トークンを付けて登録します。
- 2 本目以降は `key register` が `POST /console/v0/auth/reauth`（`action_scope: keys.manage`, `target_id: "new"`, TOTP）→ `POST /console/v0/auth/device-keys` を実行します。TOTP コードは**端末エコーなし**で入力し、ログにも残しません。
- 鍵の参照はローカル名・`key_id`・サーバー ID（`dk_...`）・`jkt` に一致します。曖昧な参照は exit 2 です。

### 認証確認と資格情報の管理

```sh
# 現在の認証（毎リクエスト署名）を確認
suzumectl auth status --server https://suzumemcp.example.com --key <name>

# 資格情報の一覧（WebAuthn / TOTP / 端末鍵）
suzumectl credentials list --server https://suzumemcp.example.com --key <name>
suzumectl credentials list --server https://suzumemcp.example.com --key <name> --json

# 資格情報の無効化（revoke）/ 削除（delete）— TOTP reauth（admin.credential.manage）必要
suzumectl credentials revoke <credential_id> --server https://suzumemcp.example.com --key <name> --yes
suzumectl credentials delete <credential_id> --server https://suzumemcp.example.com --key <name> --yes
```

- `auth status` は `GET /console/v0/auth/me` を毎回署名して送り、`principal`・`auth_method`（`device_key_rfc9421` または `device_key_dpop`）・`key_id` を表示します。セッションや Cookie は作りません。
- `credentials revoke` は `POST /console/v0/auth/credentials/{id}/disable`、`delete` は `DELETE /console/v0/auth/credentials/{id}` を呼びます。どちらも確認 → TOTP 入力 → `POST /console/v0/auth/reauth`（`admin.credential.manage`, `target_id=<id>`）→ 本操作の順で、`--yes` なしの非対話実行は TOTP 入力や通信の前に exit 2 で停止します。

### Console API 操作

署名付きで Console API を読み取ります。応答は人間向けに整形され、`--json` ではサーバー JSON をそのまま出力します（未知フィールドも保持、制御文字はサニタイズ）。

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

| コマンド | エンドポイント |
| :--- | :--- |
| `overview` | `GET /console/v0/overview` |
| `nodes list` / `nodes get` | `GET /console/v0/nodes` / `GET /console/v0/nodes/{id}` |
| `pairing list` / `approve` / `deny` | `GET /console/v0/nodes/pairings` / `POST /console/v0/nodes/pairings/{id}/decision` |
| `approvals list` / `get` / `approve` / `deny` | `GET /console/v0/approvals`・`/{id}` / `POST /console/v0/approvals/{id}/decision` |
| `jobs list` / `jobs get` | `GET /console/v0/jobs` / `GET /console/v0/jobs/{id}` |
| `activity list` | `GET /console/v0/activity` |
| `audit list` | `GET /console/v0/audit` |
| `logs tail` | `GET /console/v0/logs` |
| `credentials revoke` / `delete` | `POST /console/v0/auth/credentials/{id}/disable` / `DELETE /console/v0/auth/credentials/{id}` |

- ID をパスに埋め込むコマンドは送信前に検証します（空・`..`・`/`・`\`・制御文字・不正 UTF-8・256 バイト超を拒否し、拒否値をエラーにエコーしない）。送信時は `url.PathEscape` し、RFC 9421 の `@path` でも二重エンコードしません。
- `pairing approve` の `--code` は 8 文字の Crockford Base32 を事前検証します。`--limit` は `jobs list`・`activity list`・`audit list` が `1..500` の整数（クライアントで検証）、`logs tail` は正の整数のみをクライアントで検証し、上限 500 はサーバーがクランプします。`--since` / `--until` / `--before-id` は非負整数です。
- `pairing` と `approvals` の decision はサーバー仕様どおり reauth 不要です（`credentials revoke|delete` のみ TOTP reauth が必要）。

### SSH 経由のリモート管理

```sh
suzumectl ssh <user@host> [--port <n>] [--identity <file>] [--remote-bin <path>] [--] <remote-args...>
```

例:

```sh
suzumectl ssh admin@suzumemcp.example.com version
suzumectl ssh admin@suzumemcp.example.com admin recover <principal_id> --yes
suzumectl ssh admin@suzumemcp.example.com oauth dcr pending
suzumectl ssh admin@suzumemcp.example.com oauth code approve 12345678 --yes
suzumectl ssh admin@suzumemcp.example.com --port 2222 --identity ~/.ssh/id_ed25519 -- admin recover <principal_id>
```

- ローカルシェルは一切経由せず、`ssh` バイナリを固定 argv 配列で直接実行します。宛先の前に `--` を入れ、`-` で始まる宛先は拒否します（`-oProxyCommand=...` などのオプション注入防止）。
- リモートで許可されるのは **`version`・`admin recover`・`oauth code approve|deny`・`oauth dcr pending|approve|deny`** のみです（ホワイトリスト外は実行前にローカルで拒否）。リモートのバイナリと全引数は個別に POSIX シングルクォートします。
- `--port` は 1..65535 の 10 進整数のみ。`--identity` は存在とディレクトリでないことだけを `os.Stat` で確認し、中身は読みません。`--remote-bin` の既定は `suzumectl`。
- `StrictHostKeyChecking`・`BatchMode` などの OpenSSH オプションは一切追加せず、ユーザーの `~/.ssh/config` を尊重します。リモートで `-` から始まる引数を続ける場合は `--` の後に置きます。
- `ssh` が見つからない場合は exit 4、リモートコマンドが失敗した場合は exit 1 です。

### 秘密情報（シークレット）・TOTP の取り扱い

- TOTP コードの入力は端末エコーを無効にした端末（TTY）でのみ受け付けます。非 TTY の標準入力では exit 2（TOTP コードはエラーにも出しません）。
- reauth トークンは単発・対象 ID 束縛で、どの出力・ログにも含めません。

## 🛡️ セキュリティ設計

- **外部依存 0** — 標準ライブラリのみ。CI が `go list -m all` の結果を検査し、モジュール依存の追加を拒否します。
- **URL ガード（fail-closed）** — `--server` は `https://` 必須（ループバックのみ `http://` 可）、埋め込み資格情報（`user:pass@`）・クエリ・フラグメントを拒否。プロキシ環境変数を使わず直接接続し、TLS 1.2 以上、タイムアウト 15 秒、応答本文 1 MiB 上限。リダイレクトは同一オリジンの 1 ホップのみ許可し、`https → http` ダウングレードやクロスオリジンを拒否します。
- **RFC 9421（既定）** — ECDSA P-256 `ecdsa-p256-sha256`、`tag="suzume-console"`、署名対象は `@method` `@authority` `@path`（クエリがあれば `@query`、本文があれば `content-digest`、`Authorization` があれば `authorization`）。署名は raw `r||s` 64 バイトで、毎リクエスト新しい 16 バイト以上の `nonce` と `created`（±60 秒）を付けます。
- **DPoP（RFC 9449）** — `typ: dpop+jwt`・`alg: ES256`、公開 P-256 JWK のみ（秘密パラメータなし）、毎回新しい `jti`、`htm`/`htu`/`iat`（±60 秒）。サーバーが `401 CO_AUT208` ＋ `DPoP-Nonce` を返したら、新しい `jti` とサーバーの nonce（ノンス）で**自動で 1 回だけ再送**します。
- **Cookie を送らない** — `suzumectl` は `Cookie` ヘッダーを一切送らず、RFC 9421 と DPoP を同じリクエストに混在させません（サーバーは混在を `400 SV_REQ102` で拒否）。
- **端末鍵の保護** — 秘密鍵は `0600`、鍵ディレクトリは `0700`。グループ・他人に緩い権限、またはシンボリックリンクを検出したら fail-closed で拒否します。秘密鍵は stdout・stderr・エラー・JSON に出しません。
- **TOTP 非エコー** — コード入力は TTY のみ、エコー無効。入力値はログ・エラー・出力に含めません。
- **確認の fail-closed** — 破壊的操作（`admin recover`・`oauth code`・`oauth dcr approve|deny`・`key delete`・`credentials revoke|delete`）は `--yes` がない限り対話確認が必須。非対話で `--yes` なしは通信前に exit 2 で停止します。
- **`ssh` のオプション注入防止** — ローカルシェル非経由・固定 argv・宛先前の `--`・`-` 始まり宛先の拒否・宛先/引数の制御文字とメタ文字拒否・厳格なリモートコマンド許可リスト・全リモート引数の個別シングルクォート。
- **出力サニタイズ** — 人間向け出力の動的値は制御文字をエスケープ。`--json` も制御文字をサニタイズしつつ未知フィールドを保持します。
- **終了コード 0/1/2/3/4/5** — 成功・一般失敗・使い方エラー・認証/権限エラー・接続不可・キャンセルを明確に区別します。

> ⚠️ 本番コードで TLS 検証を無効化する設定は使っていません。自己署名 CA の検証環境では `SSL_CERT_FILE=<ca.pem>` を Go 標準の TLS クライアントに渡してください。

## 🧪 ライブ E2E 検証

実 `SuzumeMCP/server` バイナリ（`init` → `serve`、自己署名 HTTPS）と実 `suzumectl` バイナリを突き合わせた貫通検証の手順と結果は [`docs/live-e2e.md`](docs/live-e2e.md) にあります。再現用の補助スクリプトは [`scripts/live-e2e/suzumectl_live_e2e.py`](scripts/live-e2e/suzumectl_live_e2e.py) です。

## 🧩 もう 1 つのコンソール

- 🫧 [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web) — Console Profile 向けの管理者 WebUI / PWA。
- 🖥️ [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) — SuzumeMCP 管理コンソールのカタログ。

## 🎁 リリース

- SuzumeMCP の統合 **Stable** / **PreRelease** は [`SuzumeMCP/suzumemcp` の Releases](https://github.com/SuzumeMCP/suzumemcp/releases) から公開されます。
- コンポーネント単体のビルドは、このリポジトリの Releases から公開されます。`v*` タグの push で `.github/workflows/release.yml` が `CGO_ENABLED=0` の 4 ターゲットをビルドし、アーカイブと `SHA256SUMS` を添付します。

## 🔗 関連リポジトリ

- 🖥️ Server: [`SuzumeMCP/server`](https://github.com/SuzumeMCP/server)
- 🫧 WebUI: [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web)
- 🎛️ コンソールカタログ: [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles)
- 🧩 Nodes: [`SuzumeMCP/nodes`](https://github.com/SuzumeMCP/nodes)
- 🏠 統括: [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp)
---

## 🐦 SuzumeMCP について

**SuzumeMCP** は、*MCP を、どの端末からでも。* を掲げるオープンソース・セルフホストの MCP（Model Context Protocol）エコシステムです。1 つの **Server**、外向き接続だけで動く **Suzume Node Protocol**（`v0.2.0`）、管理用の **コンソール**、あらゆる端末やサービスを安全に Server へつなぐ **Nodes** で構成されます。

### 🏠 リポジトリ

| リポジトリ | 役割 |
| :--- | :--- |
| [`SuzumeMCP/.github`](https://github.com/SuzumeMCP/.github) | Organization プロフィールと全リポジトリ共通のコミュニティファイル（Issue / PR テンプレート・セキュリティポリシー・コントリビューションガイド） |
| [`SuzumeMCP/server`](https://github.com/SuzumeMCP/server) | SuzumeMCP Server — Go 製エンジン、4 Profile（MCP / Console / API / Board）、`docs/` の正本仕様 |
| [`SuzumeMCP/suzume-node-protocol`](https://github.com/SuzumeMCP/suzume-node-protocol) | Suzume Node Protocol 公式仕様書・機械可読スキーマバンドル（`v0.2.0`） |
| [`SuzumeMCP/nodes`](https://github.com/SuzumeMCP/nodes) | 公式＆コミュニティ Nodes のカタログレジストリ（`registry.json`） |
| [`SuzumeMCP/consoles`](https://github.com/SuzumeMCP/consoles) | 管理コンソールのカタログ — `console-web` と `console-cli` をまとめて紹介 |
| [`SuzumeMCP/console-web`](https://github.com/SuzumeMCP/console-web) | 管理者 WebUI / PWA（Console Profile） |
| [`SuzumeMCP/console-cli`](https://github.com/SuzumeMCP/console-cli) | `suzumectl` — GUI 依存ゼロの管理者 CLI、クロスコンパイルで全 OS 対応 |
| [`SuzumeMCP/suzumemcp`](https://github.com/SuzumeMCP/suzumemcp) | 総合案内・リリース／配布アーキテクチャ・統合 Stable / PreRelease リリースの umbrella リポジトリ |
| [`SuzumeMCP/suzumemcp.github.io`](https://github.com/SuzumeMCP/suzumemcp.github.io) | ランディングページ・ドキュメントサイト・自動更新 JSON（`/update/stable.json`, `/update/prerelease.json`） |
| [`SuzumeMCP/apt`](https://github.com/SuzumeMCP/apt) | Debian / Ubuntu 向け APT リポジトリのメタデータ＆公開鍵（`/apt/`） |
| [`SuzumeMCP/rpm`](https://github.com/SuzumeMCP/rpm) | Fedora / RHEL 向け DNF/RPM リポジトリのメタデータ＆公開鍵（`/rpm/`） |

### 🌐 配信・ドキュメント

- 公式サイト: <https://suzumemcp.dttjp.com> ・ Organization: <https://github.com/SuzumeMCP>
- Releases: <https://github.com/SuzumeMCP/suzumemcp/releases>
- 自動更新 JSON: `https://suzumemcp.dttjp.com/update/stable.json` / `https://suzumemcp.dttjp.com/update/prerelease.json`
- パッケージリポジトリ: `https://suzumemcp.dttjp.com/apt/`（APT）・`https://suzumemcp.dttjp.com/rpm/`（DNF/RPM）
- 共通規約: [`REPOSITORY_LAYOUT.md`](https://github.com/SuzumeMCP/.github/blob/main/docs/REPOSITORY_LAYOUT.md) ・ [`CONVENTIONS.md`](https://github.com/SuzumeMCP/.github/blob/main/docs/CONVENTIONS.md)

### 🤝 コントリビューション

- [コントリビューションガイド](https://github.com/SuzumeMCP/.github/blob/main/CONTRIBUTING.md)（Apache License 2.0 ＋ DCO 署名）
- [サポート](https://github.com/SuzumeMCP/.github/blob/main/SUPPORT.md) ・ [セキュリティポリシー](https://github.com/SuzumeMCP/.github/blob/main/SECURITY.md) ・ [行動規範](https://github.com/SuzumeMCP/.github/blob/main/CODE_OF_CONDUCT.md)

## 🐤 セルフホスト専用

SuzumeMCP は **セルフホストのソフトウェア** です。SuzumeMCP に **公式のクラウド版・ホスト版・マネージド SaaS 版はありません**。SuzumeMCP Organization は、SuzumeMCP の名前を使う第三者のホスティングサービスを運営しておらず、推奨もしていません。

- ✅ 自前のサーバーでの運用、改修、自社製品への組み込み、自社の顧客や従業員への提供は、Apache License 2.0 の下で歓迎します（良識ある企業の利用も歓迎）。
- ⚠️ SuzumeMCP を使ったサービスを運用する場合でも、SuzumeMCP 公式のサービスであるかのように表示したり、公式の推奨・提携・関連があると示唆したりしないでください。
- 🚫 **Apache License 2.0 第6条** に基づき、事前の書面による許可なく、「SuzumeMCP」の名称・ワードマーク・ロゴを、ホスティングサービスの名称・ドメイン・ブランディングや、公式の推奨・提携の宣伝に使用することはできません。詳しくは [TRADEMARK.md](https://github.com/SuzumeMCP/.github/blob/main/TRADEMARK.md) と [NOTICE](NOTICE) を見てね。

## 📜 ライセンス

**Apache License 2.0** — Copyright 2026 SuzumeMCP Contributors。詳しくは [LICENSE](LICENSE) と [NOTICE](NOTICE) を見てね。

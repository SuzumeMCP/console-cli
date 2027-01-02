# ライブ E2E 検証（実 `SuzumeMCP/server` × 実 `suzumectl`）

`console-cli` の `suzumectl` を、実際にビルドした `SuzumeMCP/server` のバイナリ（`init` → `serve`・自己署名 HTTPS）とローカル `console.sock` に突き合わせ、PR-1〜PR-5 のコマンドが本物のサーバーとワイヤレベルで一致することを確認した記録です。

## 検証結果（2027-01-02）

- 対象 `console-cli`: `dev` = `e62b55e03f752e51528be468f8bb458185386ada`（PR #1〜#5 マージ済み）
- 対象 `SuzumeMCP/server`: `dev` = `8e685daefddafccc24284aefec3e6acee8865c4e`
- Go: `1.27.5`（`GOTOOLCHAIN=local`）
- 結果: **ライブ E2E 全 13 チェック PASS**（項目 1〜9 の 9 件＋項目 10 の 2 件（`oauth dcr pending`・`admin recover`）＋追加の `credentials delete`（10a）と削除後の `auth status`（10b））
- **wire 不一致・バグは 0 件**。PR-1〜PR-5 の既存機能コードは変更していません。

### 10 項目の実測結果

| # | 項目 | 結果 | 実測内容 |
| :--- | :--- | :--- | :--- |
| 1 | `suzumectl meta` | ✅ exit 0（human / `--json`） | `GET /api/v0/meta` 200。`api_version=2026-12-31`、profiles 4、features 34、limits 6。TLS はテスト CA を `SSL_CERT_FILE` で検証 |
| 2 | `suzumectl key generate` | ✅ exit 0 | RFC 9421 鍵 2 本（`ecdsa-p256-sha256`）＋ DPoP 鍵 1 本（`ES256`）を生成。`key list` で 3 本を確認。`private_key.pem` は `0600`、鍵ディレクトリは `0700` |
| 3 | 1 本目の RFC 9421 鍵を登録 | ✅ HTTP 201 | テスト用管理者で TOTP Cookie ログイン（200）→ `POST /console/v0/auth/reauth`（`keys.manage`, `target_id="new"`, `single_use`, 200）→ `POST /console/v0/auth/device-keys` が `201`。返却 `id`（`dk_...`）・`key_id`・`jkt` がローカル生成値と一致 |
| 4 | `suzumectl auth status`（RFC 9421） | ✅ exit 0 | `GET /console/v0/auth/me` が単発 200。`auth_method=device_key_rfc9421`、`key_id` 一致。応答に **`Set-Cookie` なし**（HTTPS 終端プロキシで応答ヘッダを観測）、`console_sessions` 行数は 1 → 1 で増加なし |
| 5 | `suzumectl key register`（DPoP 鍵） | ✅ exit 0 | 1 本目の RFC 9421 鍵で署名して `POST /console/v0/auth/reauth`（`keys.manage`, `target_id="new"`, TOTP 非エコー入力）→ `POST /console/v0/auth/device-keys`（201）。DPoP 鍵の `key_id`・`jkt` 一致、ローカル `meta.json` に `id` と `server` を保存 |
| 6 | `suzumectl auth status`（DPoP） | ✅ exit 0 | `GET /console/v0/auth/me` が **2 段**: 1 回目 `401 CO_AUT208` ＋ `DPoP-Nonce` ヘッダ → 新しい `jti` と nonce で自動再送 → 2 回目 200。`auth_method=device_key_dpop`、`key_id` 一致 |
| 7 | Console API 読み取り | ✅ exit 0（human / `--json` とも） | `overview`・`nodes list`（`--all` 含む）・`credentials list`・`activity list`・`audit list`・`logs tail` がすべて成功。`--json` はサーバー JSON をそのまま取得でき、全件 JSON として妥当（chunked 応答の `audit list` 含む）。追加で `pairing list`・`approvals list`・`jobs list` も成功 |
| 8 | `suzumectl credentials revoke`（2 本目の DPoP 鍵） | ✅ exit 0 | `credentials list --json` で得た資格情報 ID を対象に、TOTP 非エコー入力 → `POST /console/v0/auth/reauth`（`admin.credential.manage`, `target_id=<id>`）→ `POST /console/v0/auth/credentials/{id}/disable` が 200。`status=disabled`。追加で `credentials delete` も実行し `status=deleted` を確認 |
| 9 | 無効化後の `auth status`（DPoP） | ✅ exit 3（human / `--json`） | HTTP 401 `CO_AUT206`（detail: `DPoP device key is not active or not an ES256 key`）。削除後は同じく exit 3・401 `CO_AUT206`（detail: `DPoP device key is not registered`）。`--json` のエラーエンベロープは `{"error":{code,http_status:401,retryable:false,…}}` |
| 10 | ローカル admin IPC（`console.sock`） | ✅ exit 0 | `suzumectl oauth dcr pending` が `[]`（human は「No pending DCR clients.」）を取得。`suzumectl admin recover <principal_id> --socket … --yes` が 200 で `sessions_revoked=1`, `tokens_revoked=0`, `action=recovery_via_cli` |

### 参考: 検証中の HTTP 応答内訳

観測プロキシ経由のリクエストは合計 40 件で、内訳は 200 が 33 件・201 が 2 件（device-keys 登録 2 回）・401 が 5 件（DPoP nonce チャレンジ 2 回、無効化・削除後の DPoP 認証 3 回）でした。`Set-Cookie` が付いたのは TOTP Cookie ログインの 1 回だけです。

## 再現手順

`SuzumeMCP/server` のソースは本リポジトリに含めません。別チェックアウトでサーバーをビルドし、一時ディレクトリで動かします。

### 1. サーバーをビルドする

```sh
git clone https://github.com/SuzumeMCP/server.git
cd server && git checkout 8e685dae   # 検証時の dev
CGO_ENABLED=0 go build -o /tmp/suzume-e2e/suzumemcp ./cmd/suzumemcp
```

### 2. 自己署名 TLS 証明書と設定を用意する

```sh
D=/tmp/suzume-e2e
mkdir -p $D/data
openssl ecparam -name prime256v1 -genkey -noout -out $D/ca.key
openssl req -x509 -new -key $D/ca.key -days 2 -subj "/CN=SuzumeMCP E2E CA" -out $D/ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out $D/server.key
openssl req -new -key $D/server.key -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -out $D/server.csr
openssl x509 -req -in $D/server.csr -CA $D/ca.pem -CAkey $D/ca.key -CAcreateserial \
  -days 2 -copy_extensions copy -out $D/server.crt
```

`$D/config.toml`（`public_url` は `suzumectl` から見える HTTPS オリジン。直接つなぐなら `https://127.0.0.1:<listen port>`）:

```toml
public_url = "https://127.0.0.1:18443"
data_dir = "/tmp/suzume-e2e/data"
master_key_path = "/tmp/suzume-e2e/master.key"

[server]
listen = "127.0.0.1:18443"
tls_cert = "/tmp/suzume-e2e/server.crt"
tls_key = "/tmp/suzume-e2e/server.key"

[console]
mfa = "totp"
socket_path = "/tmp/suzume-e2e/console.sock"
```

### 3. `init` とテスト用管理者の準備

```sh
$D/suzumemcp init --config $D/config.toml
$D/suzumemcp serve --config $D/config.toml
```

サーバーには管理者を対話的に作る CLI がまだないため、検証ではサーバーモジュール内の**使い捨て Go ヘルパー**を 1 本ビルドして、`init` 済みの一時データディレクトリに次を投入しました（リポジトリにはコミットしません）。

- `principals` に `kind=owner`・`status=active`・`is_console_admin=true` の管理者を 1 行（`store.CreatePrincipal`）
- `totp_credentials` に 20 バイトの TOTP シークレットを KEK で AAD `totp_credentials|<id>` の下に暗号化して 2 行（`crypto.Seal` → `store.CreateTotpCredential`）。2 本あるので、同じ 30 秒ウィンドウ内に複数回の TOTP reauth を行えます

### 4. `suzumectl` 側の検証スクリプトを実行する

```sh
CGO_ENABLED=0 go build -o $D/suzumectl ./cmd/suzumectl

SSL_CERT_FILE=$D/ca.pem python3 scripts/live-e2e/suzumectl_live_e2e.py \
  --suzumectl $D/suzumectl \
  --server https://127.0.0.1:18443 \
  --ca $D/ca.pem \
  --key-dir $D/keys \
  --principal admin \
  --totp-secret <BASE32 SECRET 1> --totp-secret <BASE32 SECRET 2> \
  --socket $D/console.sock \
  --principal-id <principal_id>
```

- 環境変数 `SUZUMECTL_LIVE_SERVER`・`SUZUMECTL_LIVE_CA_FILE`・`SUZUMECTL_LIVE_KEY_DIR`・`SUZUMECTL_LIVE_TOTP_SECRETS`（カンマ区切り）・`SUZUMECTL_LIVE_SOCKET`・`SUZUMECTL_LIVE_PRINCIPAL_ID` でも渡せます。
- 鍵ディレクトリは mode `0700` が必要です（スクリプトが作成・確認し、そうでなければ fail-closed で停止します）。
- スクリプトは POSIX の TOTP 非エコー TTY 入力（`pty`）を使うため、Linux / macOS で実行してください。

## 検証で確認した注意点

- **TOTP の単発性**: サーバーは同じ TOTP 資格情報で使用済みステップ以下のコードを拒否します。スクリプトは各シークレットの使用済みステップを記録し、次の未使用ステップ（±1 ステップ許容内）を生成し、必要なら次の 30 秒ウィンドウを待ちます。
- **`--key-dir` の権限**: 既存ディレクトリを `--key-dir` に指定する場合、mode が `0700` でないと `device key permissions are too open` で拒否されます（設計どおりの fail-closed）。README にも明記しました。
- **self-signed CA**: 本番コードで TLS 検証を無効化する設定は使っていません。テストでは `SSL_CERT_FILE=<ca.pem>` を `suzumectl` に渡して検証しています。

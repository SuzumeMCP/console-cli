package main

import (
	"encoding/json"
	stderrors "errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuzumeMCP/console-cli/internal/exitcode"
)

// metaExampleJSON is the confirmed GET /api/v0/meta document from
// SuzumeMCP/server docs/structured/meta.example.json (the exact contract of
// internal/entry/discovery/meta.go).
const metaExampleJSON = `{
  "server": {
    "name": "SuzumeMCP",
    "version": "0.1.0",
    "commit": "0000000",
    "build_time": "2026-12-31T00:00:00Z"
  },
  "api_version": "2026-12-31",
  "profiles": {
    "mcp": {
      "version": "0.1.0",
      "status": "recommended",
      "mandatory": true,
      "endpoint": "/mcp"
    },
    "console": {
      "version": "0.1.0",
      "status": "recommended",
      "mandatory": true,
      "endpoint": "/console/v0"
    },
    "api": {
      "version": "0.1.0",
      "status": "recommended",
      "mandatory": true,
      "endpoint": "/api/v0"
    },
    "board": {
      "version": "0.1.0",
      "status": "recommended",
      "mandatory": true,
      "endpoint": "/board/v0"
    }
  },
  "features": {
    "oauth.pkce_s256": true,
    "oauth.opaque_tokens": true,
    "oauth.dcr": "disabled",
    "oauth.cimd": true,
    "oauth.console_audience": "pre_registered_only",
    "oauth.access_token_ttl_sec": 3600,
    "console.webauthn": true,
    "console.totp": true,
    "console.device_key_dpop": true,
    "console.device_key_rfc9421": true,
    "console.sse": true,
    "console.reauth_ttl_sec": 300,
    "mcp.protocol_modern": "2026-07-28",
    "mcp.protocol_legacy": [
      "2025-11-25",
      "2025-06-18",
      "2025-03-26"
    ],
    "mcp.static_bearer": true,
    "mcp.ai_tools": false,
    "api.events_long_poll": true,
    "api.events_long_poll_max_sec": 30,
    "api.uploads": true,
    "board.enabled": true,
    "board.schema": "suzumemcp.board/1",
    "board.schema_version": "2026-12-31",
    "board.schema_changed_event": true,
    "files.share": true,
    "files.webdav": true,
    "files.path_modes": [
      "posix",
      "native"
    ],
    "files.cas_versions": true,
    "node.snp": "0.2.0",
    "node.snp_range": ">=0.2.0 <1.0.0",
    "node.live_fps_max": 10,
    "node.live_fps_default": 5,
    "node.e2ee_policy": "prefer",
    "experimental.enabled": false,
    "experimental.features": []
  },
  "limits": {
    "pre_signature_body_max_bytes": 65536,
    "max_body_bytes": 1048576,
    "chunk_max_bytes": 8388608,
    "content_max_bytes": 1073741824,
    "events_long_poll_max_sec": 30,
    "storage_max_bytes": 10737418240
  },
  "time": "2026-12-31T12:00:00Z"
}`

// withMetaTestClient makes `suzumectl meta` trust the httptest TLS
// certificate while keeping the production redirect guard and timeout.
func withMetaTestClient(t *testing.T, ts *httptest.Server) {
	t.Helper()
	old := newMetaHTTPClient
	newMetaHTTPClient = func(timeout time.Duration) *http.Client {
		c := ts.Client()
		c.Timeout = timeout
		c.CheckRedirect = metaCheckRedirect
		return c
	}
	t.Cleanup(func() { newMetaHTTPClient = old })
}

func withMetaTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := metaTimeout
	metaTimeout = d
	t.Cleanup(func() { metaTimeout = old })
}

func jsonResponse(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func assertNoRawControlRunes(t *testing.T, label, s string) {
	t.Helper()
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x202e {
			t.Errorf("%s contains raw control rune %U: %q", label, r, s)
		}
	}
}

// envelope decodes the --json error envelope and checks its exact shape.
func decodeErrorEnvelope(t *testing.T, raw string) map[string]any {
	t.Helper()
	if !json.Valid([]byte(raw)) {
		t.Fatalf("stderr is not valid JSON: %q", raw)
	}
	var top map[string]any
	if err := json.Unmarshal([]byte(raw), &top); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if len(top) != 1 {
		t.Fatalf("envelope top-level keys = %v, want only error", top)
	}
	obj, ok := top["error"].(map[string]any)
	if !ok {
		t.Fatalf("error is not an object: %v", top)
	}
	if len(obj) != 5 {
		t.Fatalf("error keys = %v, want exactly code, http_status, retryable, detail, hint", obj)
	}
	for _, k := range []string{"code", "http_status", "retryable", "detail", "hint"} {
		if _, ok := obj[k]; !ok {
			t.Fatalf("error object missing key %q: %v", k, obj)
		}
	}
	return obj
}

func TestMetaSuccessHumanOverTLS(t *testing.T) {
	var gotMethod, gotPath, gotAccept, gotUA string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotAccept, gotUA = r.Header.Get("Accept"), r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, metaExampleJSON)
	}))
	defer ts.Close()
	withMetaTestClient(t, ts)

	code, out, errOut := runArgs(t, []string{"--server", ts.URL, "meta"}, nil)
	if code != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v0/meta" {
		t.Errorf("request = %s %s, want GET /api/v0/meta", gotMethod, gotPath)
	}
	if gotAccept != "application/json" || gotUA != "suzumectl" {
		t.Errorf("headers Accept=%q User-Agent=%q", gotAccept, gotUA)
	}

	for _, want := range []string{
		"SuzumeMCP server meta\n",
		"  server.name: SuzumeMCP\n",
		"  server.version: 0.1.0\n",
		"  server.commit: 0000000\n",
		"  server.build_time: 2026-12-31T00:00:00Z\n",
		"  api_version: 2026-12-31\n",
		"  time: 2026-12-31T12:00:00Z\n",
		"\nProfiles:\n",
		"  mcp: version=0.1.0 status=recommended mandatory=true endpoint=/mcp\n",
		"  console: version=0.1.0 status=recommended mandatory=true endpoint=/console/v0\n",
		"  api: version=0.1.0 status=recommended mandatory=true endpoint=/api/v0\n",
		"  board: version=0.1.0 status=recommended mandatory=true endpoint=/board/v0\n",
		"\nFeatures (34):\n",
		"  oauth.dcr: disabled\n",
		"  oauth.access_token_ttl_sec: 3600\n",
		"  mcp.protocol_modern: 2026-07-28\n",
		`  mcp.protocol_legacy: ["2025-11-25","2025-06-18","2025-03-26"]` + "\n",
		"  mcp.ai_tools: false\n",
		"  experimental.enabled: false\n",
		"  experimental.features: []\n",
		"\nLimits (6):\n",
		"  pre_signature_body_max_bytes: 65536\n",
		"  max_body_bytes: 1048576\n",
		"  chunk_max_bytes: 8388608\n",
		"  content_max_bytes: 1073741824\n",
		"  events_long_poll_max_sec: 30\n",
		"  storage_max_bytes: 10737418240\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}

	// Profiles are printed in the canonical mcp, console, api, board order.
	order := []string{"\nProfiles:\n", "  mcp:", "  console:", "  api:", "  board:", "\nFeatures (34):\n"}
	last := -1
	for _, marker := range order {
		idx := strings.Index(out, marker)
		if idx <= last {
			t.Errorf("profile marker %q out of order in:\n%s", marker, out)
		}
		last = idx
	}
}

func TestMetaLoopbackHTTPAllowed(t *testing.T) {
	// Plain http:// to a loopback host must work with the production client
	// (deterministic default, no test client override).
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"api_version":"2026-12-31","server":{"name":"SuzumeMCP","version":"0.1.0"},"features":{"api.events_long_poll":true}}`)
	}))
	defer ts.Close()
	if !strings.HasPrefix(ts.URL, "http://127.0.0.1:") {
		t.Fatalf("httptest URL is not loopback http: %s", ts.URL)
	}

	code, out, errOut := runArgs(t, []string{"--server", ts.URL, "meta"}, nil)
	if code != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, errOut)
	}
	if hits.Load() != 1 {
		t.Errorf("hits = %d, want 1", hits.Load())
	}
	if !strings.Contains(out, "api_version: 2026-12-31") || !strings.Contains(out, "api.events_long_poll: true") {
		t.Errorf("stdout = %q", out)
	}
}

func TestMetaBasePathAndEnv(t *testing.T) {
	var gotPath atomic.Value
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"api_version":"2026-12-31"}`)
	}))
	defer ts.Close()

	// Environment variable SUZUMECTL_SERVER, with a base path and trailing slash.
	code, out, errOut := runArgs(t, []string{"meta"}, map[string]string{"SUZUMECTL_SERVER": ts.URL + "/suzume/"})
	if code != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, errOut)
	}
	if p := gotPath.Load(); p != "/suzume/api/v0/meta" {
		t.Errorf("requested path = %v, want /suzume/api/v0/meta", p)
	}
	if !strings.Contains(out, "api_version: 2026-12-31") {
		t.Errorf("stdout = %q", out)
	}
}

func TestMetaMissingServer(t *testing.T) {
	code, out, errOut := runArgs(t, []string{"meta"}, nil)
	if code != exitcode.Usage {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, exitcode.Usage, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "--server") || !strings.Contains(errOut, "SUZUMECTL_SERVER") {
		t.Errorf("stderr = %q, want --server / SUZUMECTL_SERVER hint", errOut)
	}

	// In --json mode the same usage error is the machine-readable envelope.
	code, out, errOut = runArgs(t, []string{"--json", "meta"}, nil)
	if code != exitcode.Usage {
		t.Fatalf("json exit = %d, want %d", code, exitcode.Usage)
	}
	if out != "" {
		t.Errorf("json stdout = %q, want empty", out)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if obj["code"] != "" || obj["http_status"] != float64(0) || obj["retryable"] != false {
		t.Errorf("json usage envelope = %v", obj)
	}
	if d, _ := obj["detail"].(string); !strings.Contains(d, "--server") {
		t.Errorf("json usage detail = %q", obj["detail"])
	}
	if h, _ := obj["hint"].(string); !strings.Contains(h, "suzumectl help") {
		t.Errorf("json usage hint = %q", obj["hint"])
	}
	if strings.Count(errOut, "\n") != 1 {
		t.Errorf("stderr must be only the JSON envelope line: %q", errOut)
	}
}

func TestNormalizeServerBase(t *testing.T) {
	valid := []struct {
		raw      string
		wantHost string
		wantPath string
	}{
		{"https://suzumemcp.dttjp.com", "suzumemcp.dttjp.com", ""},
		{"HTTPS://Example.COM/base/", "Example.COM", "/base/"},
		{"http://127.0.0.1:8080", "127.0.0.1:8080", ""},
		{"http://127.0.0.1", "127.0.0.1", ""},
		{"http://127.0.0.2:80", "127.0.0.2:80", ""},
		{"http://[::1]:8080", "[::1]:8080", ""},
		{"http://[::1]", "[::1]", ""},
		{"http://[::ffff:127.0.0.1]:80", "[::ffff:127.0.0.1]:80", ""},
		{"http://localhost:3000", "localhost:3000", ""},
		{"http://LOCALHOST", "LOCALHOST", ""},
		{"http://localhost.", "localhost.", ""},
	}
	for _, tc := range valid {
		u, err := normalizeServerBase(tc.raw)
		if err != nil {
			t.Errorf("normalizeServerBase(%q) error: %v", tc.raw, err)
			continue
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			t.Errorf("normalizeServerBase(%q) scheme = %q", tc.raw, u.Scheme)
		}
		if u.Host != tc.wantHost || u.Path != tc.wantPath {
			t.Errorf("normalizeServerBase(%q) host=%q path=%q, want %q %q", tc.raw, u.Host, u.Path, tc.wantHost, tc.wantPath)
		}
	}
	if u, err := normalizeServerBase("HTTPS://Example.COM/base/"); err != nil || u.Scheme != "https" {
		t.Errorf("scheme should be normalized to lowercase: %v %v", u, err)
	}

	invalid := []string{
		"",
		"ftp://example.com",
		"file:///etc/passwd",
		"wss://example.com",
		"https://",
		"https:example.com",
		"not-a-url",
		"//example.com",
		"https://example.com?x=1",
		"https://example.com/?",
		"https://example.com/#frag",
		"https://alice:s3cr3t@example.com",
		"https://alice@example.com",
		"http://alice:s3cr3t@127.0.0.1:8080",
		"http://example.com",
		"http://example.com:8080",
		"http://192.0.2.1:8080",
		"http://[2001:db8::1]",
		"http://127.0.0.1.evil.example",
		"http://localhost.evil.example",
		"https://exa mple.com",
		" https://example.com",
		"https://example.com ",
		"https://example.com\n",
		"https://example.com\x1b[31m",
		"https://example.com:badport",
		"https://" + strings.Repeat("a", maxServerURLBytes) + ".example",
	}
	for _, raw := range invalid {
		u, err := normalizeServerBase(raw)
		if err == nil {
			t.Errorf("normalizeServerBase(%q) = %v, want error", raw, u)
			continue
		}
		var ue *usageError
		if !stderrors.As(err, &ue) {
			t.Errorf("normalizeServerBase(%q) error %v is not a usageError", raw, err)
		}
		msg := err.Error()
		if raw != "" && strings.Contains(msg, raw) {
			t.Errorf("normalizeServerBase(%q) echoed the raw URL: %q", raw, msg)
		}
		for _, secret := range []string{"alice", "s3cr3t"} {
			if strings.Contains(msg, secret) {
				t.Errorf("normalizeServerBase(%q) leaked %q: %q", raw, secret, msg)
			}
		}
	}
}

func TestMetaURLCredentialsRejectedAndNotEchoed(t *testing.T) {
	cases := []string{
		"https://alice:s3cr3t@example.com",
		"https://alice:s3cr3t@example.com/base",
		"http://alice:s3cr3t@127.0.0.1:8080",
		"https://alice@example.com",
	}
	for _, raw := range cases {
		for _, args := range [][]string{
			{"--server", raw, "meta"},
			{"--server", raw, "--json", "meta"},
		} {
			code, out, errOut := runArgs(t, args, nil)
			if code != exitcode.Usage {
				t.Errorf("%v: exit = %d, want %d (stderr %q)", args, code, exitcode.Usage, errOut)
			}
			if out != "" {
				t.Errorf("%v: stdout = %q, want empty", args, out)
			}
			for _, secret := range []string{"alice", "s3cr3t", "example.com", "127.0.0.1:8080"} {
				if strings.Contains(errOut, secret) {
					t.Errorf("%v: stderr leaked %q: %q", args, secret, errOut)
				}
			}
			if args[2] == "--json" {
				obj := decodeErrorEnvelope(t, errOut)
				if obj["code"] != "" || obj["http_status"] != float64(0) {
					t.Errorf("%v: envelope = %v", args, obj)
				}
				if d, _ := obj["detail"].(string); !strings.Contains(d, "credentials") {
					t.Errorf("%v: json detail = %q", args, obj["detail"])
				}
			} else if !strings.Contains(errOut, "embedded credentials") {
				t.Errorf("%v: stderr = %q, want credentials rejection", args, errOut)
			}
		}
	}
}

func TestMetaPlainHTTPRemoteRejected(t *testing.T) {
	for _, raw := range []string{
		"http://example.com",
		"http://203.0.113.10:8080",
		"http://[2001:db8::1]/",
		"http://127.0.0.1.nip.io",
	} {
		code, out, errOut := runArgs(t, []string{"--server", raw, "meta"}, nil)
		if code != exitcode.Usage {
			t.Errorf("%q: exit = %d, want %d (stderr %q)", raw, code, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("%q: stdout = %q, want empty", raw, out)
		}
		if !strings.Contains(errOut, "plaintext http://") || !strings.Contains(errOut, "loopback") {
			t.Errorf("%q: stderr = %q", raw, errOut)
		}
		if strings.Contains(errOut, raw) {
			t.Errorf("%q: stderr echoed the URL: %q", raw, errOut)
		}
	}
}

func TestMetaArgsAndFlags(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		jsonResponse(w, http.StatusOK, metaExampleJSON)
	}))
	defer ts.Close()

	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--server", ts.URL, "meta", "extra"}, "meta takes no arguments"},
		{[]string{"--server", ts.URL, "--yes", "meta"}, "--yes is not valid for 'meta'"},
		{[]string{"--server", ts.URL, "--principal", "p1", "meta"}, "--principal is not valid for 'meta'"},
		{[]string{"--server", ts.URL, "--reason", "r", "meta"}, "--reason is not valid for 'meta'"},
		{[]string{"--server", ts.URL, "--acknowledge-redirect-host", "meta"}, "--acknowledge-redirect-host is not valid for 'meta'"},
	}
	for _, tc := range cases {
		code, out, errOut := runArgs(t, tc.args, nil)
		if code != exitcode.Usage {
			t.Errorf("%v: exit = %d, want %d (stderr %q)", tc.args, code, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("%v: stdout = %q, want empty", tc.args, out)
		}
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: stderr = %q, want %q", tc.args, errOut, tc.want)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("rejected invocations must not contact the server: %d hits", hits.Load())
	}
}

func TestMetaResponseSizeLimit(t *testing.T) {
	if metaMaxResponseBytes != 1<<20 {
		t.Fatalf("metaMaxResponseBytes = %d, want 1 MiB (1048576)", metaMaxResponseBytes)
	}
	big := `{"api_version":"2026-12-31","pad":"` + strings.Repeat("A", int(metaMaxResponseBytes)) + `"}`
	if int64(len(big)) <= metaMaxResponseBytes {
		t.Fatalf("test body is not over the limit: %d", len(big))
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, big)
	}))
	defer ts.Close()

	code, out, errOut := runArgs(t, []string{"--server", ts.URL, "meta"}, nil)
	if code != exitcode.Failure {
		t.Errorf("exit = %d, want %d (stderr %q)", code, exitcode.Failure, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "exceeds size limit") || !strings.Contains(errOut, "1048576") {
		t.Errorf("stderr = %q", errOut)
	}

	// --json reports the same failure as the JSON envelope.
	code, out, errOut = runArgs(t, []string{"--server", ts.URL, "--json", "meta"}, nil)
	if code != exitcode.Failure || out != "" {
		t.Errorf("json: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "exceeds size limit") {
		t.Errorf("json size-limit detail = %q", obj["detail"])
	}
}

func TestMetaTimeout(t *testing.T) {
	withMetaTimeout(t, 150*time.Millisecond)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer ts.Close()

	start := time.Now()
	code, out, errOut := runArgs(t, []string{"--server", ts.URL, "meta"}, nil)
	elapsed := time.Since(start)
	if code != exitcode.Unavailable {
		t.Errorf("exit = %d, want %d (stderr %q)", code, exitcode.Unavailable, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "timeout after") {
		t.Errorf("stderr = %q, want timeout message", errOut)
	}
	if elapsed > 4*time.Second {
		t.Errorf("meta did not time out promptly: elapsed %s", elapsed)
	}
}

func TestMetaConnectionRefused(t *testing.T) {
	// Grab a free loopback port, then close it so the dial is refused.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := ts.URL
	ts.Close()

	code, out, errOut := runArgs(t, []string{"--server", url, "meta"}, nil)
	if code != exitcode.Unavailable {
		t.Errorf("exit = %d, want %d (stderr %q)", code, exitcode.Unavailable, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "cannot reach SuzumeMCP server") || !strings.Contains(errOut, "connection failed") {
		t.Errorf("stderr = %q", errOut)
	}
	// .invalid is never resolvable; the failure is also an unreachable server.
	code, _, errOut = runArgs(t, []string{"--server", "https://suzumectl-test.invalid", "meta"}, nil)
	if code != exitcode.Unavailable {
		t.Errorf("invalid host exit = %d, want %d (stderr %q)", code, exitcode.Unavailable, errOut)
	}
}

func TestMetaNon2xxFormatting(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		body       string
		wantCode   int
		wantSubstr []string
	}{
		{
			name:   "401 CO_AUT205 session expired",
			status: http.StatusUnauthorized,
			body:   `{"code":"CO_AUT205","name":"CONSOLE_SESSION_EXPIRED","http_status":401,"retryable":false,"detail":"session expired"}`,
			// 401 is authentication failure -> exit 3.
			wantCode: exitcode.Auth,
			wantSubstr: []string{
				"CO_AUT205 [CONSOLE_SESSION_EXPIRED] (HTTP 401, retryable=false): セッション期限切れ / 未認証",
				"  detail: session expired",
				"  hint: ",
				"再ログイン",
			},
		},
		{
			name:     "403 EPERM peer denied",
			status:   http.StatusForbidden,
			body:     `{"error":"EPERM","code":"EPERM","http_status":403,"detail":"peer uid is not allowed to use the console socket"}`,
			wantCode: exitcode.Auth,
			wantSubstr: []string{
				"EPERM (HTTP 403, retryable=false): コンソールソケットを使う権限がない",
				"sudo -u suzumemcp",
				"root",
				"peer uid is not allowed to use the console socket",
			},
		},
		{
			name:     "500 SV_SYS902 internal error",
			status:   http.StatusInternalServerError,
			body:     `{"code":"SV_SYS902","name":"INTERNAL_ERROR","http_status":500,"retryable":false,"detail":"db exploded"}`,
			wantCode: exitcode.Failure,
			wantSubstr: []string{
				"SV_SYS902 [INTERNAL_ERROR] (HTTP 500, retryable=false): サーバー内部エラー",
				"  detail: db exploded",
			},
		},
		{
			name:     "418 unknown future code",
			status:   http.StatusTeapot,
			body:     `{"code":"XX_FUTURE999","name":"FUTURE_ERROR","http_status":418,"retryable":true,"detail":"future detail"}`,
			wantCode: exitcode.Failure,
			wantSubstr: []string{
				"XX_FUTURE999 [FUTURE_ERROR] (HTTP 418, retryable=true)",
				"  detail: future detail",
				"  hint: ",
			},
		},
		{
			name:     "502 non-JSON proxy page",
			status:   http.StatusBadGateway,
			body:     "bad gateway\n<html>proxy</html>",
			wantCode: exitcode.Failure,
			wantSubstr: []string{
				"server error (HTTP 502, retryable=false)",
				"  detail: bad gateway",
				"  hint: ",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer ts.Close()

			code, out, errOut := runArgs(t, []string{"--server", ts.URL, "meta"}, nil)
			if code != tc.wantCode {
				t.Errorf("exit = %d, want %d (stderr %q)", code, tc.wantCode, errOut)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			for _, w := range tc.wantSubstr {
				if !strings.Contains(errOut, w) {
					t.Errorf("stderr missing %q:\n%s", w, errOut)
				}
			}
		})
	}
}

func TestMetaJSONOutput(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, metaExampleJSON)
	}))
	defer ts.Close()

	code, out, errOut := runArgs(t, []string{"--server", ts.URL, "--json", "meta"}, nil)
	if code != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	if strings.TrimSpace(out) != strings.TrimSpace(metaExampleJSON) {
		t.Errorf("--json should emit the server JSON as-is:\n%s", out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Errorf("--json output should end with a newline")
	}
	var doc metaDocument
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout is not valid JSON: %v", err)
	}
	if doc.APIVersion != "2026-12-31" || doc.Server.Version != "0.1.0" || len(doc.Features) != 34 {
		t.Errorf("decoded meta doc = %+v", doc)
	}
}

func TestMetaJSONErrorEnvelope(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":"CO_AUT205","name":"CONSOLE_SESSION_EXPIRED","http_status":401,"retryable":false,"detail":"session expired"}`)
	}))
	defer ts.Close()

	code, out, errOut := runArgs(t, []string{"--server", ts.URL, "--json", "meta"}, nil)
	if code != exitcode.Auth {
		t.Errorf("exit = %d, want %d (stderr %q)", code, exitcode.Auth, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty on error", out)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if obj["code"] != "CO_AUT205" {
		t.Errorf("code = %v", obj["code"])
	}
	if obj["http_status"] != float64(401) {
		t.Errorf("http_status = %v", obj["http_status"])
	}
	if obj["retryable"] != false {
		t.Errorf("retryable = %v", obj["retryable"])
	}
	if obj["detail"] != "session expired" {
		t.Errorf("detail = %v", obj["detail"])
	}
	if h, _ := obj["hint"].(string); !strings.Contains(h, "再ログイン") {
		t.Errorf("hint = %v", obj["hint"])
	}
	if strings.Contains(errOut, "suzumectl: ") {
		t.Errorf("stderr must contain only the JSON envelope: %q", errOut)
	}

	// Unknown code with retryable=true keeps everything in the envelope.
	ts2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, `{"code":"XX_FUTURE999","name":"FUTURE_ERROR","http_status":418,"retryable":true,"detail":"future detail"}`)
	}))
	defer ts2.Close()
	code, out, errOut = runArgs(t, []string{"--server", ts2.URL, "--json", "meta"}, nil)
	if code != exitcode.Failure || out != "" {
		t.Errorf("unknown json: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	obj = decodeErrorEnvelope(t, errOut)
	if obj["code"] != "XX_FUTURE999" || obj["http_status"] != float64(418) || obj["retryable"] != true || obj["detail"] != "future detail" {
		t.Errorf("unknown envelope = %v", obj)
	}
	if h, _ := obj["hint"].(string); h == "" {
		t.Errorf("unknown code should still carry a generic hint")
	}
}

func TestMetaControlCharactersEscaped(t *testing.T) {
	doc := map[string]any{
		"server": map[string]any{
			"name":       "Suzume\x1b[31mMCP",
			"version":    "0.1.0\u009b\u202e",
			"commit":     "abc\x07def",
			"build_time": "2026-12-31T00:00:00Z",
		},
		"api_version": "2026-12-31",
		"profiles": map[string]any{
			"mcp": map[string]any{"version": "0.1.0", "status": "recommended", "mandatory": true, "endpoint": "/mcp\u009b"},
		},
		"features": map[string]any{
			"evil.feature": "x\u009b\u202e\x1b]0;owned\x07",
			"ok.flag":      true,
		},
		"limits": map[string]any{"max_body_bytes": 1048576},
		"time":   "2026-12-31T12:00:00Z",
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doc: %v", err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer ts.Close()

	code, out, errOut := runArgs(t, []string{"--server", ts.URL, "meta"}, nil)
	if code != exitcode.OK {
		t.Fatalf("human exit = %d, want 0 (stderr %q)", code, errOut)
	}
	assertNoRawControlRunes(t, "human stdout", out)
	for _, want := range []string{`\x1b`, `\x07`, `\x1b]0;owned`, `\u009b`, `\u202e`, "ok.flag: true"} {
		if !strings.Contains(out, want) {
			t.Errorf("human stdout missing escaped %q:\n%s", want, out)
		}
	}

	code, out, errOut = runArgs(t, []string{"--server", ts.URL, "--json", "meta"}, nil)
	if code != exitcode.OK {
		t.Fatalf("json exit = %d, want 0 (stderr %q)", code, errOut)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("--json output is not valid JSON: %q", out)
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") || strings.Contains(out, "\u009b") || strings.Contains(out, "\u202e") {
		t.Errorf("--json wire output contains raw control characters: %q", out)
	}
	if !strings.Contains(out, `\\u009b`) || !strings.Contains(out, `\\u202e`) {
		t.Errorf("--json output should text-escape non-printable runes: %q", out)
	}

	// Error detail with control characters: escaped in human and JSON modes.
	tsErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"code":"SV_REQ102","name":"INVALID_PARAMETER","http_status":400,"retryable":false,"detail":"bad \u001b[31m\u009b\u202e"}`+"\n")
	}))
	defer tsErr.Close()

	code, out, errOut = runArgs(t, []string{"--server", tsErr.URL, "meta"}, nil)
	if code != exitcode.Failure || out != "" {
		t.Fatalf("err human: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertNoRawControlRunes(t, "human stderr", errOut)
	for _, want := range []string{`bad \x1b[31m`, `\u009b`, `\u202e`, "SV_REQ102"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("human stderr missing escaped %q: %q", want, errOut)
		}
	}

	code, out, errOut = runArgs(t, []string{"--server", tsErr.URL, "--json", "meta"}, nil)
	if code != exitcode.Failure || out != "" {
		t.Fatalf("err json: exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !json.Valid([]byte(errOut)) {
		t.Fatalf("json stderr is not valid JSON: %q", errOut)
	}
	if strings.Contains(errOut, "\x1b") || strings.Contains(errOut, "\u009b") || strings.Contains(errOut, "\u202e") {
		t.Errorf("json stderr contains raw control characters: %q", errOut)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, `\u009b`) || strings.ContainsRune(d, '\u009b') || strings.ContainsRune(d, '\u202e') {
		t.Errorf("json error detail = %q", d)
	}
}

func TestMetaRedirects(t *testing.T) {
	// Target of cross-origin redirects must never be contacted.
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		jsonResponse(w, http.StatusOK, metaExampleJSON)
	}))
	defer target.Close()

	t.Run("cross-origin refused", func(t *testing.T) {
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/api/v0/meta", http.StatusFound)
		}))
		defer src.Close()
		code, out, errOut := runArgs(t, []string{"--server", src.URL, "meta"}, nil)
		if code != exitcode.Failure {
			t.Errorf("exit = %d, want %d (stderr %q)", code, exitcode.Failure, errOut)
		}
		if out != "" {
			t.Errorf("stdout = %q, want empty", out)
		}
		if !strings.Contains(errOut, "redirect refused") || !strings.Contains(errOut, "cross-origin") {
			t.Errorf("stderr = %q", errOut)
		}
		if targetHits.Load() != 0 {
			t.Errorf("cross-origin target was contacted %d times", targetHits.Load())
		}
	})

	t.Run("https to http downgrade refused", func(t *testing.T) {
		src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/api/v0/meta", http.StatusFound)
		}))
		defer src.Close()
		withMetaTestClient(t, src)
		code, out, errOut := runArgs(t, []string{"--server", src.URL, "meta"}, nil)
		if code != exitcode.Failure {
			t.Errorf("exit = %d, want %d (stderr %q)", code, exitcode.Failure, errOut)
		}
		if out != "" {
			t.Errorf("stdout = %q, want empty", out)
		}
		if !strings.Contains(errOut, "redirect refused") || !strings.Contains(errOut, "downgrade") {
			t.Errorf("stderr = %q", errOut)
		}
		if targetHits.Load() != 0 {
			t.Errorf("downgrade target was contacted %d times", targetHits.Load())
		}
	})

	t.Run("same-origin single redirect allowed", func(t *testing.T) {
		var paths []string
		src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			if r.URL.Path == "/api/v0/meta" {
				http.Redirect(w, r, "/api/v0/meta2", http.StatusFound)
				return
			}
			jsonResponse(w, http.StatusOK, metaExampleJSON)
		}))
		defer src.Close()
		withMetaTestClient(t, src)
		code, out, errOut := runArgs(t, []string{"--server", src.URL, "meta"}, nil)
		if code != exitcode.OK {
			t.Fatalf("exit = %d, want 0 (stderr %q)", code, errOut)
		}
		if !strings.Contains(out, "api_version: 2026-12-31") {
			t.Errorf("stdout = %q", out)
		}
		if len(paths) != 2 || paths[0] != "/api/v0/meta" || paths[1] != "/api/v0/meta2" {
			t.Errorf("requested paths = %v", paths)
		}
	})

	t.Run("redirect chain longer than one hop refused", func(t *testing.T) {
		var hops atomic.Int32
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hops.Add(1)
			switch r.URL.Path {
			case "/api/v0/meta":
				http.Redirect(w, r, "/hop1", http.StatusFound)
			case "/hop1":
				http.Redirect(w, r, "/hop2", http.StatusFound)
			default:
				jsonResponse(w, http.StatusOK, metaExampleJSON)
			}
		}))
		defer src.Close()
		code, out, errOut := runArgs(t, []string{"--server", src.URL, "meta"}, nil)
		if code != exitcode.Failure || out != "" {
			t.Errorf("exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if !strings.Contains(errOut, "redirect refused") || !strings.Contains(errOut, "too many redirects") {
			t.Errorf("stderr = %q", errOut)
		}
		if hops.Load() != 2 {
			t.Errorf("hops = %d, want 2 (second redirect refused before following)", hops.Load())
		}
	})

	t.Run("redirect target with credentials refused without echo", func(t *testing.T) {
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://alice:s3cr3t@127.0.0.1:1/api/v0/meta")
			w.WriteHeader(http.StatusFound)
		}))
		defer src.Close()
		code, out, errOut := runArgs(t, []string{"--server", src.URL, "meta"}, nil)
		if code != exitcode.Failure || out != "" {
			t.Errorf("exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if strings.Contains(errOut, "alice") || strings.Contains(errOut, "s3cr3t") {
			t.Errorf("stderr leaked credentials from redirect target: %q", errOut)
		}
		if !strings.Contains(errOut, "redirect refused") || !strings.Contains(errOut, "credentials") {
			t.Errorf("stderr = %q", errOut)
		}
	})

	t.Run("redirect without Location is a non-2xx error", func(t *testing.T) {
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusFound)
		}))
		defer src.Close()
		code, out, errOut := runArgs(t, []string{"--server", src.URL, "meta"}, nil)
		if code != exitcode.Failure || out != "" {
			t.Errorf("exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if !strings.Contains(errOut, "HTTP 302") {
			t.Errorf("stderr = %q", errOut)
		}
	})
}

func TestMetaInvalidResponses(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"html login page", "<html><body>login</body></html>", "not a JSON object"},
		{"empty body", "", "empty response body"},
		{"array body", `[{"api_version":"2026-12-31"}]`, "not a JSON object"},
		{"missing api_version", `{"server":{"name":"SuzumeMCP"}}`, "missing api_version"},
		{"broken json", `{"api_version":"2026-12-31"`, "invalid meta response"},
		{"trailing data", `{"api_version":"2026-12-31"} {"extra":true}`, "trailing data"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			defer ts.Close()
			code, out, errOut := runArgs(t, []string{"--server", ts.URL, "meta"}, nil)
			if code != exitcode.Failure {
				t.Errorf("exit = %d, want %d (stderr %q)", code, exitcode.Failure, errOut)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, "invalid meta response") || !strings.Contains(errOut, tc.want) {
				t.Errorf("stderr = %q, want %q", errOut, tc.want)
			}
		})
	}

	// Unknown extra fields and unknown features/limits keys are accepted
	// (adding fields is compatible) and shown in sorted order.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"api_version":"2026-12-31","future_field":{"a":1},"features":{"zz.new":true,"aa.new":"x"},"limits":{"zz_limit":9}}`)
	}))
	defer ts.Close()
	code, out, errOut := runArgs(t, []string{"--server", ts.URL, "meta"}, nil)
	if code != exitcode.OK {
		t.Fatalf("extra fields exit = %d (stderr %q)", code, errOut)
	}
	for _, want := range []string{"  aa.new: x\n", "  zz.new: true\n", "  zz_limit: 9\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestHelpMentionsMeta(t *testing.T) {
	code, out, errOut := runArgs(t, []string{"help"}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("help exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{
		"meta [--server <url>] [--json]",
		"/api/v0/meta",
		"127.0.0.1, ::1, localhost",
		`{"error":{code,http_status,retryable,detail,hint}}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("help output missing %q", want)
		}
	}
}

func TestMetaRejectsURLWhitespaceInArgs(t *testing.T) {
	// A URL passed through --server with embedded whitespace must be refused
	// as invalid, not trimmed into something valid.
	code, out, errOut := runArgs(t, []string{"--server", "https://example.com\n", "meta"}, nil)
	if code != exitcode.Usage || out != "" {
		t.Errorf("exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "invalid server URL") {
		t.Errorf("stderr = %q", errOut)
	}
}

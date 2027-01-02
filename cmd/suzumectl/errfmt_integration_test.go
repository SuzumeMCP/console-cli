//go:build !windows

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/console-cli/internal/exitcode"
)

// TestExistingConsoleCommandsRenderErrorsThroughErrfmt checks that the PR-2
// console.sock commands (admin recover, oauth code, oauth dcr) now render
// their server errors through internal/errfmt: code, name, HTTP status,
// retryable, description, escaped detail and a next-step hint in human mode,
// and the {"error":{...}} envelope in --json mode.
func TestExistingConsoleCommandsRenderErrorsThroughErrfmt(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		args     []string
		wantExit int
		want     []string
	}{
		{
			name:     "admin recover EPERM",
			status:   http.StatusForbidden,
			body:     `{"error":"EPERM","code":"EPERM","http_status":403,"detail":"peer uid is not allowed to use the console socket"}`,
			args:     []string{"--yes", "admin", "recover", "--principal", "prn-1"},
			wantExit: exitcode.Auth,
			want: []string{
				"EPERM (HTTP 403, retryable=false)",
				"sudo -u suzumemcp",
				"root",
				"  detail: peer uid is not allowed to use the console socket",
				"  hint: ",
			},
		},
		{
			name:     "oauth code approve CSRF",
			status:   http.StatusForbidden,
			body:     `{"code":"CO_AUT203","name":"CSRF_OR_ORIGIN_INVALID","http_status":403,"retryable":false,"detail":"origin check failed"}`,
			args:     []string{"--yes", "oauth", "code", "approve", "12345678"},
			wantExit: exitcode.Auth,
			want: []string{
				"CO_AUT203 [CSRF_OR_ORIGIN_INVALID] (HTTP 403, retryable=false): CSRF トークン / Origin・Sec-Fetch-Site の検証エラー",
				"  detail: origin check failed",
				"  hint: ",
			},
		},
		{
			name:     "oauth dcr deny session expired",
			status:   http.StatusUnauthorized,
			body:     `{"code":"CO_AUT205","name":"CONSOLE_SESSION_EXPIRED","http_status":401,"retryable":false,"detail":"session expired"}`,
			args:     []string{"--yes", "oauth", "dcr", "deny", "client-1"},
			wantExit: exitcode.Auth,
			want: []string{
				"CO_AUT205 [CONSOLE_SESSION_EXPIRED] (HTTP 401, retryable=false): セッション期限切れ / 未認証",
				"再ログイン",
			},
		},
		{
			name:     "oauth dcr pending non-auth error",
			status:   http.StatusServiceUnavailable,
			body:     `{"code":"SV_SYS901","name":"SERVICE_UNAVAILABLE","http_status":503,"retryable":true,"detail":"starting up"}`,
			args:     []string{"oauth", "dcr", "pending"},
			wantExit: exitcode.Failure,
			want: []string{
				"SV_SYS901 [SERVICE_UNAVAILABLE] (HTTP 503, retryable=true): 一時的に利用不可",
				"  detail: starting up",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc := startFakeConsole(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body+"\n")
			})
			code, out, errOut := runCLI(t, fc, tc.args...)
			if code != tc.wantExit {
				t.Errorf("exit = %d, want %d (stderr %q)", code, tc.wantExit, errOut)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			for _, w := range tc.want {
				if !strings.Contains(errOut, w) {
					t.Errorf("stderr missing %q:\n%s", w, errOut)
				}
			}
		})
	}
}

func TestExistingConsoleCommandsJSONErrorEnvelope(t *testing.T) {
	fc := startFakeConsole(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":"CO_AUT208","name":"CONSOLE_USE_DPOP_NONCE","http_status":401,"retryable":true,"detail":"dpop nonce required"}`+"\n")
	})
	code, out, errOut := runCLI(t, fc, "--json", "--yes", "oauth", "code", "approve", "12345678")
	if code != exitcode.Auth {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, exitcode.Auth, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty on error", out)
	}
	if !json.Valid([]byte(errOut)) {
		t.Fatalf("stderr is not valid JSON: %q", errOut)
	}
	var env struct {
		Error struct {
			Code       string `json:"code"`
			HTTPStatus int    `json:"http_status"`
			Retryable  bool   `json:"retryable"`
			Detail     string `json:"detail"`
			Hint       string `json:"hint"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(errOut), &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if env.Error.Code != "CO_AUT208" || env.Error.HTTPStatus != 401 || !env.Error.Retryable {
		t.Errorf("envelope = %+v", env.Error)
	}
	if env.Error.Detail != "dpop nonce required" {
		t.Errorf("detail = %q", env.Error.Detail)
	}
	if !strings.Contains(env.Error.Hint, "DPoP-Nonce") {
		t.Errorf("hint = %q", env.Error.Hint)
	}
}

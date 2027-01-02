//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzumeMCP/console-cli/internal/exitcode"
)

// ---------------------------------------------------------------- fake server

type fakeRequest struct {
	Method      string
	Path        string // escaped path exactly as received (r.URL.EscapedPath())
	ContentType string
	Body        []byte
}

type fakeConsole struct {
	t        *testing.T
	sock     string
	srv      *http.Server
	mu       sync.Mutex
	requests []fakeRequest
}

// startFakeConsole starts an HTTP/1.1-over-Unix-socket server that records
// every request before handing it to h.
func startFakeConsole(t *testing.T, h http.HandlerFunc) *fakeConsole {
	t.Helper()
	dir, err := os.MkdirTemp("", "sctl")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	sock := filepath.Join(dir, "c.sock")
	if len(sock) > 107 {
		os.RemoveAll(dir)
		t.Fatalf("socket path is %d bytes (> 107): %s", len(sock), sock)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		os.RemoveAll(dir)
		t.Fatalf("listen unix: %v", err)
	}
	fc := &fakeConsole{t: t, sock: sock}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fc.mu.Lock()
		fc.requests = append(fc.requests, fakeRequest{
			Method:      r.Method,
			Path:        r.URL.EscapedPath(),
			ContentType: r.Header.Get("Content-Type"),
			Body:        append([]byte(nil), body...),
		})
		fc.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		h(w, r)
	})
	fc.srv = &http.Server{Handler: handler}
	go func() { _ = fc.srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = fc.srv.Shutdown(ctx)
		_ = os.RemoveAll(dir)
	})
	return fc
}

func (fc *fakeConsole) snapshot() []fakeRequest {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return append([]fakeRequest(nil), fc.requests...)
}

func writeJSONResp(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

type catalogErrorBody struct {
	Code       string `json:"code"`
	Name       string `json:"name"`
	HTTPStatus int    `json:"http_status"`
	Retryable  bool   `json:"retryable"`
	Detail     string `json:"detail,omitempty"`
}

func writeCatalogErr(w http.ResponseWriter, status int, code, name, detail string) {
	writeJSONResp(w, status, catalogErrorBody{Code: code, Name: name, HTTPStatus: status, Retryable: false, Detail: detail})
}

func decodeOneJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}

var testCode8Re = regexp.MustCompile(`^[0-9]{8}$`)

// validClientIDLikeServer mirrors the server's validClientID rule.
func validClientIDLikeServer(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	if strings.Contains(id, "..") {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x20 || c == 0x7f || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

// parseDCRPathLikeServer mirrors parseDCRPath in internal/consoleipc/server.go.
func parseDCRPathLikeServer(escapedPath string) (clientID, action string, ok bool) {
	const prefix = "/v0/oauth/dcr/"
	if !strings.HasPrefix(escapedPath, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(escapedPath, prefix)
	var tail string
	switch {
	case strings.HasSuffix(rest, "/approve"):
		action, tail = "approve", strings.TrimSuffix(rest, "/approve")
	case strings.HasSuffix(rest, "/deny"):
		action, tail = "deny", strings.TrimSuffix(rest, "/deny")
	default:
		return "", "", false
	}
	if tail == "" || strings.Contains(tail, "/") {
		return "", "", false
	}
	id, err := url.PathUnescape(tail)
	if err != nil || !validClientIDLikeServer(id) {
		return "", "", false
	}
	return id, action, true
}

// fakeState configures mirrorServerHandler.
type fakeState struct {
	mu               sync.Mutex
	recoverResult    recoverResult
	requireDangerAck bool
	codeClientID     string
	codeRedirectURI  string
	codeWarning      phishingWarning
	pending          []dcrClientView
	dcrViews         map[string]dcrClientView
	denyResult       *dcrDenyResult
}

// mirrorServerHandler implements the same routes, request bodies, response
// shapes and status codes as SuzumeMCP/server internal/consoleipc/server.go.
func mirrorServerHandler(st *fakeState) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
		body, _ := io.ReadAll(r.Body)
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) > 0 && ct != "" && ct != "application/json" {
			writeCatalogErr(w, http.StatusBadRequest, "SV_REQ103", "REQUEST_UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json")
			return
		}
		switch r.URL.Path {
		case "/v0/admin/recover":
			if r.Method != http.MethodPost {
				writeCatalogErr(w, http.StatusMethodNotAllowed, "SV_REQ302", "REQUEST_METHOD_NOT_ALLOWED", "")
				return
			}
			if len(trimmed) == 0 {
				writeCatalogErr(w, http.StatusBadRequest, "SV_REQ101", "REQUEST_INVALID", "request body is required")
				return
			}
			var req struct {
				PrincipalID string `json:"principal_id"`
			}
			if err := decodeOneJSON(trimmed, &req); err != nil {
				writeCatalogErr(w, http.StatusBadRequest, "SV_REQ101", "REQUEST_INVALID", "request body is not valid JSON")
				return
			}
			if strings.TrimSpace(req.PrincipalID) == "" {
				writeCatalogErr(w, http.StatusBadRequest, "SV_REQ102", "REQUEST_PARAMETER_INVALID", "principal_id is required")
				return
			}
			st.mu.Lock()
			res := st.recoverResult
			st.mu.Unlock()
			if res.PrincipalID == "" {
				res.PrincipalID = req.PrincipalID
			}
			if res.Action == "" {
				res.Action = "recovery_via_cli"
			}
			writeJSONResp(w, http.StatusOK, res)
		case "/v0/oauth/code/approve", "/v0/oauth/code/deny":
			if r.Method != http.MethodPost {
				writeCatalogErr(w, http.StatusMethodNotAllowed, "SV_REQ302", "REQUEST_METHOD_NOT_ALLOWED", "")
				return
			}
			approve := strings.HasSuffix(r.URL.Path, "/approve")
			if len(trimmed) == 0 {
				writeCatalogErr(w, http.StatusBadRequest, "SV_REQ101", "REQUEST_INVALID", "request body is required")
				return
			}
			var req oauthCodeRequest
			if err := decodeOneJSON(trimmed, &req); err != nil {
				writeCatalogErr(w, http.StatusBadRequest, "SV_REQ101", "REQUEST_INVALID", "request body is not valid JSON")
				return
			}
			if strings.TrimSpace(req.RequestID) == "" {
				if !testCode8Re.MatchString(strings.TrimSpace(req.Code)) {
					writeCatalogErr(w, http.StatusBadRequest, "SV_REQ102", "REQUEST_PARAMETER_INVALID", "code must be exactly 8 digits")
					return
				}
			}
			st.mu.Lock()
			requireAck := st.requireDangerAck
			clientID := st.codeClientID
			redirect := st.codeRedirectURI
			warning := st.codeWarning
			st.mu.Unlock()
			if approve && requireAck && !req.AcknowledgeRedirectHost {
				writeCatalogErr(w, http.StatusBadRequest, "SV_REQ102", "REQUEST_PARAMETER_INVALID", "acknowledge_redirect_host is required for a danger phishing warning")
				return
			}
			if clientID == "" {
				clientID = "client-code-1"
			}
			if redirect == "" {
				redirect = "http://127.0.0.1:8080/callback"
			}
			decision := "denied"
			if approve {
				decision = "approved"
			}
			writeJSONResp(w, http.StatusOK, decideResult{
				RequestID:                "req-" + req.Code,
				Decision:                 decision,
				ClientID:                 clientID,
				RedirectURI:              redirect,
				DecidedAt:                1767312000,
				AcknowledgedRedirectHost: req.AcknowledgeRedirectHost,
				PhishingWarning:          warning,
			})
		case "/v0/oauth/dcr/pending":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeCatalogErr(w, http.StatusMethodNotAllowed, "SV_REQ302", "REQUEST_METHOD_NOT_ALLOWED", "")
				return
			}
			st.mu.Lock()
			views := make([]dcrClientView, len(st.pending))
			copy(views, st.pending)
			st.mu.Unlock()
			writeJSONResp(w, http.StatusOK, views)
		default:
			clientID, action, ok := parseDCRPathLikeServer(r.URL.EscapedPath())
			if !ok {
				writeCatalogErr(w, http.StatusNotFound, "SV_REQ301", "REQUEST_NOT_FOUND", "")
				return
			}
			if r.Method != http.MethodPost {
				writeCatalogErr(w, http.StatusMethodNotAllowed, "SV_REQ302", "REQUEST_METHOD_NOT_ALLOWED", "")
				return
			}
			if action == "approve" {
				if len(trimmed) > 0 {
					var probe struct{}
					if err := decodeOneJSON(trimmed, &probe); err != nil {
						writeCatalogErr(w, http.StatusBadRequest, "SV_REQ101", "REQUEST_INVALID", "request body is not valid JSON")
						return
					}
				}
				st.mu.Lock()
				view, found := st.dcrViews[clientID]
				st.mu.Unlock()
				if !found {
					view = dcrClientView{}
				}
				view.ClientID = clientID
				if view.RegistrationStatus == "" {
					view.RegistrationStatus = "approved"
				}
				if view.RegistrationMethod == "" {
					view.RegistrationMethod = "dcr"
				}
				writeJSONResp(w, http.StatusOK, view)
				return
			}
			var req dcrDenyRequest
			if len(trimmed) > 0 {
				if err := decodeOneJSON(trimmed, &req); err != nil {
					writeCatalogErr(w, http.StatusBadRequest, "SV_REQ101", "REQUEST_INVALID", "request body is not valid JSON")
					return
				}
			}
			st.mu.Lock()
			res := st.denyResult
			st.mu.Unlock()
			if res == nil {
				res = &dcrDenyResult{ClientID: clientID, Status: "denied", Deleted: true}
			}
			writeJSONResp(w, http.StatusOK, res)
		}
	}
}

// runCLI runs suzumectl against fc with extra args and no stdin.
func runCLI(t *testing.T, fc *fakeConsole, args ...string) (int, string, string) {
	t.Helper()
	full := append([]string{"--socket", fc.sock}, args...)
	return runWithStdin(t, full, "", nil)
}

func runCLIStdin(t *testing.T, fc *fakeConsole, stdin string, args ...string) (int, string, string) {
	t.Helper()
	full := append([]string{"--socket", fc.sock}, args...)
	return runWithStdin(t, full, stdin, nil)
}

// ---------------------------------------------------------------- tests

func TestAdminRecoverIntegration(t *testing.T) {
	st := &fakeState{recoverResult: recoverResult{TokensRevoked: 7, SessionsRevoked: 3, Action: "recovery_via_cli"}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "--yes", "admin", "recover", "--principal", "prn-admin-1")
	if exit != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	for _, want := range []string{
		"Administrator recovered",
		"principal_id: prn-admin-1",
		"sessions_revoked: 3",
		"tokens_revoked: 7",
		"action: recovery_via_cli",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	reqs := fc.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Method != http.MethodPost || req.Path != "/v0/admin/recover" {
		t.Errorf("request = %s %s", req.Method, req.Path)
	}
	if req.ContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", req.ContentType)
	}
	if string(req.Body) != `{"principal_id":"prn-admin-1"}` {
		t.Errorf("body = %q", req.Body)
	}
	var decoded map[string]any
	if err := json.Unmarshal(req.Body, &decoded); err != nil {
		t.Fatalf("body is not valid JSON: %v", err)
	}
	if len(decoded) != 1 {
		t.Errorf("request body keys = %v, want only principal_id", decoded)
	}
}

func TestAdminRecoverPositionalAndJSON(t *testing.T) {
	st := &fakeState{recoverResult: recoverResult{TokensRevoked: 2, SessionsRevoked: 1}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "--json", "--yes", "admin", "recover", "prn-admin-2")
	if exit != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	var res recoverResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("stdout is not valid JSON (%v): %q", err, out)
	}
	if res.PrincipalID != "prn-admin-2" || res.SessionsRevoked != 1 || res.TokensRevoked != 2 || res.Action != "recovery_via_cli" {
		t.Errorf("JSON result = %+v", res)
	}
	reqs := fc.snapshot()
	if len(reqs) != 1 || string(reqs[0].Body) != `{"principal_id":"prn-admin-2"}` {
		t.Errorf("requests = %+v", reqs)
	}

	// --principal and a positional value together are refused.
	exit, out, _ = runCLI(t, fc, "--yes", "admin", "recover", "--principal", "a", "b")
	if exit != exitcode.Usage || out != "" {
		t.Errorf("conflicting principal: exit=%d stdout=%q", exit, out)
	}
	if len(fc.snapshot()) != 1 {
		t.Errorf("conflicting principal must not reach the socket")
	}
}

func TestAdminRecoverConfirmation(t *testing.T) {
	st := &fakeState{}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	// Non-interactive stdin without --yes fails closed and sends nothing.
	exit, out, errOut := runCLIStdin(t, fc, "yes\n", "admin", "recover", "--principal", "prn-c")
	if exit != exitcode.Usage {
		t.Errorf("non-interactive exit = %d, want %d (stderr %q)", exit, exitcode.Usage, errOut)
	}
	if out != "" {
		t.Errorf("non-interactive stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "confirmation required") {
		t.Errorf("stderr = %q", errOut)
	}
	if len(fc.snapshot()) != 0 {
		t.Fatalf("non-interactive refusal must not send a request")
	}

	// Interactive session: "yes" proceeds.
	withTerminal(t, true)
	exit, out, errOut = runCLIStdin(t, fc, "yes\n", "admin", "recover", "--principal", "prn-c")
	if exit != exitcode.OK {
		t.Fatalf("interactive yes exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if !strings.Contains(errOut, "revokes ALL existing sessions and refresh tokens") {
		t.Errorf("prompt missing consequences: %q", errOut)
	}
	if !strings.Contains(errOut, "Type 'yes' to confirm") {
		t.Errorf("prompt missing confirmation line: %q", errOut)
	}
	if !strings.Contains(out, "principal_id: prn-c") {
		t.Errorf("stdout = %q", out)
	}
	if len(fc.snapshot()) != 1 {
		t.Fatalf("requests = %d, want 1", len(fc.snapshot()))
	}

	// "no" cancels with exit 5 and sends nothing.
	exit, out, errOut = runCLIStdin(t, fc, "no\n", "admin", "recover", "--principal", "prn-c")
	if exit != exitcode.Canceled {
		t.Errorf("interactive no exit = %d, want %d (stderr %q)", exit, exitcode.Canceled, errOut)
	}
	if out != "" {
		t.Errorf("interactive no stdout = %q, want empty", out)
	}
	if len(fc.snapshot()) != 1 {
		t.Errorf("declined confirmation must not send a request")
	}

	// EOF cancels with exit 5.
	exit, _, _ = runCLIStdin(t, fc, "", "admin", "recover", "--principal", "prn-c")
	if exit != exitcode.Canceled {
		t.Errorf("interactive EOF exit = %d, want %d", exit, exitcode.Canceled)
	}
	if len(fc.snapshot()) != 1 {
		t.Errorf("EOF confirmation must not send a request")
	}

	// "  Yes " (trimmed, case-insensitive) is accepted.
	exit, _, errOut = runCLIStdin(t, fc, "  Yes \n", "admin", "recover", "--principal", "prn-c")
	if exit != exitcode.OK {
		t.Errorf("interactive Yes exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if len(fc.snapshot()) != 2 {
		t.Errorf("requests = %d, want 2", len(fc.snapshot()))
	}
}

func TestOAuthCodeApproveIntegration(t *testing.T) {
	st := &fakeState{codeWarning: phishingWarning{
		Level:     "caution",
		Reasons:   []string{"dynamic_registration"},
		MessageJA: "注意してください",
	}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "--yes", "oauth", "code", "approve", "48291573")
	if exit != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	for _, want := range []string{
		"OAuth authorization approved",
		"request_id: req-48291573",
		"decision: approved",
		"client_id: client-code-1",
		"redirect_uri: http://127.0.0.1:8080/callback",
		"decided_at: 2026-01-02T00:00:00Z",
		"acknowledged_redirect_host: false",
		"phishing_warning: caution (dynamic_registration)",
		"注意してください",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	reqs := fc.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Method != http.MethodPost || req.Path != "/v0/oauth/code/approve" {
		t.Errorf("request = %s %s", req.Method, req.Path)
	}
	if req.ContentType != "application/json" {
		t.Errorf("Content-Type = %q", req.ContentType)
	}
	wantBody := `{"request_id":"","code":"48291573","acknowledge_redirect_host":false,"reason":"","principal_id":""}`
	if string(req.Body) != wantBody {
		t.Errorf("body = %q, want %q", req.Body, wantBody)
	}
	if strings.Contains(string(req.Body), "48291573") != true {
		t.Errorf("code missing from body")
	}
}

func TestOAuthCodeDenyIntegration(t *testing.T) {
	st := &fakeState{}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "--yes", "--reason", "user requested", "--principal", "prn-9",
		"oauth", "code", "deny", "48291573")
	if exit != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	for _, want := range []string{
		"OAuth authorization denied",
		"request_id: req-48291573",
		"decision: denied",
		"acknowledged_redirect_host: false",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	reqs := fc.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Method != http.MethodPost || req.Path != "/v0/oauth/code/deny" {
		t.Errorf("request = %s %s", req.Method, req.Path)
	}
	wantBody := `{"request_id":"","code":"48291573","acknowledge_redirect_host":false,"reason":"user requested","principal_id":"prn-9"}`
	if string(req.Body) != wantBody {
		t.Errorf("body = %q, want %q", req.Body, wantBody)
	}
}

func TestOAuthCodeJSON(t *testing.T) {
	st := &fakeState{}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "--json", "--yes", "oauth", "code", "approve", "48291573")
	if exit != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	var res decideResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("stdout is not valid JSON (%v): %q", err, out)
	}
	if res.RequestID != "req-48291573" || res.Decision != "approved" || res.ClientID != "client-code-1" {
		t.Errorf("JSON result = %+v", res)
	}
	if res.DecidedAt != 1767312000 {
		t.Errorf("decided_at = %d", res.DecidedAt)
	}
}

func TestOAuthCodeDangerAcknowledgement(t *testing.T) {
	st := &fakeState{
		requireDangerAck: true,
		codeWarning: phishingWarning{
			Level:     "danger",
			Reasons:   []string{"non_loopback_redirect"},
			MessageJA: "危険なリダイレクト先です",
		},
	}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	// Without --acknowledge-redirect-host the server rejects (400 SV_REQ102).
	exit, out, errOut := runCLI(t, fc, "--yes", "oauth", "code", "approve", "48291573")
	if exit != exitcode.Failure {
		t.Errorf("exit = %d, want %d (stderr %q)", exit, exitcode.Failure, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "SV_REQ102") || !strings.Contains(errOut, "acknowledge_redirect_host") {
		t.Errorf("stderr = %q", errOut)
	}

	// With the flag the request carries acknowledge_redirect_host=true.
	exit, out, errOut = runCLI(t, fc, "--yes", "--acknowledge-redirect-host", "oauth", "code", "approve", "48291573")
	if exit != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if !strings.Contains(out, "acknowledged_redirect_host: true") {
		t.Errorf("stdout = %q", out)
	}
	reqs := fc.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2", len(reqs))
	}
	var second oauthCodeRequest
	if err := json.Unmarshal(reqs[1].Body, &second); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if !second.AcknowledgeRedirectHost || second.Code != "48291573" {
		t.Errorf("request body = %+v", second)
	}
}

func TestOAuthCodeInvalidSendsNoRequest(t *testing.T) {
	fc := startFakeConsole(t, mirrorServerHandler(&fakeState{}))
	for _, code := range []string{"1234", "1234567a", "1234-678", "1234\n567", "12345678 "} {
		exit, out, errOut := runCLI(t, fc, "--yes", "oauth", "code", "approve", code)
		if exit != exitcode.Usage {
			t.Errorf("code %q: exit = %d, want %d (stderr %q)", code, exit, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("code %q: stdout = %q", code, out)
		}
		if strings.ContainsAny(errOut, "\x1b\t\r") {
			t.Errorf("code %q: stderr has raw control chars: %q", code, errOut)
		}
	}
	if len(fc.snapshot()) != 0 {
		t.Errorf("invalid codes must not reach the socket: %d requests", len(fc.snapshot()))
	}
}

func TestOAuthCodeInteractiveConfirmation(t *testing.T) {
	st := &fakeState{}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	// Non-interactive without --yes: refused, nothing sent.
	exit, out, errOut := runCLIStdin(t, fc, "yes\n", "oauth", "code", "approve", "48291573")
	if exit != exitcode.Usage || out != "" {
		t.Errorf("non-interactive: exit=%d stdout=%q stderr=%q", exit, out, errOut)
	}
	if len(fc.snapshot()) != 0 {
		t.Fatalf("non-interactive confirmation must not send a request")
	}

	withTerminal(t, true)
	exit, out, errOut = runCLIStdin(t, fc, "yes\n", "oauth", "code", "deny", "48291573")
	if exit != exitcode.OK {
		t.Fatalf("interactive yes exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if !strings.Contains(errOut, "Deny the pending OAuth authorization request") {
		t.Errorf("prompt = %q", errOut)
	}
	if !strings.Contains(errOut, "Type 'yes' to confirm") {
		t.Errorf("prompt missing confirm line: %q", errOut)
	}
	if !strings.Contains(out, "OAuth authorization denied") {
		t.Errorf("stdout = %q", out)
	}
	if strings.Contains(errOut, "48291573") {
		t.Errorf("prompt must not echo the approval code: %q", errOut)
	}

	exit, out, _ = runCLIStdin(t, fc, "nope\n", "oauth", "code", "approve", "48291573")
	if exit != exitcode.Canceled {
		t.Errorf("interactive decline exit = %d, want %d", exit, exitcode.Canceled)
	}
	if out != "" {
		t.Errorf("interactive decline stdout = %q", out)
	}
	if len(fc.snapshot()) != 1 {
		t.Errorf("declined confirmation must not send a request")
	}
}

func TestOAuthDCRPendingEmpty(t *testing.T) {
	fc := startFakeConsole(t, mirrorServerHandler(&fakeState{}))

	exit, out, errOut := runCLI(t, fc, "oauth", "dcr", "pending")
	if exit != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q", errOut)
	}
	if !strings.Contains(out, "No pending DCR clients.") {
		t.Errorf("stdout = %q", out)
	}
	if strings.Contains(out, "CLIENT ID") {
		t.Errorf("empty listing should not print a table header: %q", out)
	}
	reqs := fc.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if reqs[0].Method != http.MethodGet || reqs[0].Path != "/v0/oauth/dcr/pending" {
		t.Errorf("request = %s %s", reqs[0].Method, reqs[0].Path)
	}
	if len(reqs[0].Body) != 0 {
		t.Errorf("GET body = %q, want empty", reqs[0].Body)
	}

	// --json emits the server's empty array.
	exit, out, errOut = runCLI(t, fc, "--json", "oauth", "dcr", "pending")
	if exit != exitcode.OK || strings.TrimSpace(out) != "[]" {
		t.Errorf("json: exit=%d stdout=%q stderr=%q", exit, out, errOut)
	}
}

func TestOAuthDCRPendingMultiple(t *testing.T) {
	now := int64(1767312000)
	st := &fakeState{pending: []dcrClientView{
		{
			ClientID:           "client-alpha",
			ClientName:         "Alpha App",
			RedirectURIs:       []string{"http://127.0.0.1:9000/cb"},
			RedirectHosts:      []string{"http://127.0.0.1:9000"},
			GrantTypes:         []string{"authorization_code"},
			Scope:              "mcp:read",
			RegistrationMethod: "dcr",
			RegistrationStatus: "pending_approval",
			CreatedAt:          now - 3600,
			ExpiresAt:          now + 86399,
			RemainingSec:       86399,
			PhishingWarning:    phishingWarning{Level: "none"},
		},
		{
			ClientID:           "client-beta",
			ClientName:         "Beta Client",
			RedirectURIs:       []string{"https://beta.example/cb"},
			RedirectHosts:      []string{"https://beta.example", "http://localhost:3000"},
			GrantTypes:         []string{"authorization_code"},
			Scope:              "mcp:read mcp:write",
			RegistrationMethod: "dcr",
			RegistrationStatus: "pending_approval",
			CreatedAt:          now - 60,
			ExpiresAt:          now + 90,
			RemainingSec:       90,
			PhishingWarning: phishingWarning{
				Level:     "danger",
				Reasons:   []string{"non_loopback_redirect", "write_scope"},
				MessageJA: "リダイレクト先を確認してください",
			},
		},
	}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "oauth", "dcr", "pending")
	if exit != exitcode.OK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	for _, want := range []string{
		"CLIENT ID", "CLIENT NAME", "REDIRECT HOSTS", "SCOPE", "REMAINING", "WARNING",
		"client-alpha", "Alpha App", "http://127.0.0.1:9000", "mcp:read", "23h59m", "none",
		"client-beta", "Beta Client", "https://beta.example", "http://localhost:3000", "1m30s", "danger",
		"Warnings:", "non_loopback_redirect", "write_scope", "リダイレクト先を確認してください",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}

	// --json returns the server's JSON array as-is (2 entries).
	exit, out, errOut = runCLI(t, fc, "--json", "oauth", "dcr", "pending")
	if exit != exitcode.OK {
		t.Fatalf("json exit = %d (stderr %q)", exit, errOut)
	}
	if !strings.HasPrefix(out, `[{"client_id":"client-alpha"`) {
		t.Errorf("JSON output was not the server response as-is: %q", out)
	}
	var views []dcrClientView
	if err := json.Unmarshal([]byte(out), &views); err != nil {
		t.Fatalf("invalid JSON: %v: %q", err, out)
	}
	if len(views) != 2 || views[1].ClientID != "client-beta" {
		t.Errorf("views = %+v", views)
	}
	if views[1].PhishingWarning.MessageJA != "リダイレクト先を確認してください" {
		t.Errorf("warning = %+v", views[1].PhishingWarning)
	}

	// Extra arguments are rejected before any request.
	before := len(fc.snapshot())
	exit, out, _ = runCLI(t, fc, "oauth", "dcr", "pending", "extra")
	if exit != exitcode.Usage || out != "" {
		t.Errorf("extra arg: exit=%d stdout=%q", exit, out)
	}
	if len(fc.snapshot()) != before {
		t.Errorf("extra arg must not send a request")
	}
}

func TestOAuthDCRApproveDenyIntegration(t *testing.T) {
	st := &fakeState{dcrViews: map[string]dcrClientView{
		"client-1": {
			ClientID:                "client-1",
			ClientName:              "Cool Client",
			ClientURI:               "https://client.example",
			RedirectURIs:            []string{"http://127.0.0.1:9000/cb"},
			RedirectHosts:           []string{"http://127.0.0.1:9000"},
			GrantTypes:              []string{"authorization_code"},
			Scope:                   "mcp:read",
			TokenEndpointAuthMethod: "none",
			RegistrationMethod:      "dcr",
			RegistrationStatus:      "approved",
			ApprovedBy:              "suzumemcp",
			ApprovedAt:              1767312000,
			PhishingWarning:         phishingWarning{Level: "none"},
		},
	}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "--yes", "oauth", "dcr", "approve", "client-1")
	if exit != exitcode.OK {
		t.Fatalf("approve exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	for _, want := range []string{
		"DCR client approved",
		"client_id: client-1",
		"client_name: Cool Client",
		"client_uri: https://client.example",
		"registration_method: dcr",
		"registration_status: approved",
		"redirect_uris: http://127.0.0.1:9000/cb",
		"redirect_hosts: http://127.0.0.1:9000",
		"scope: mcp:read",
		"approved_by: suzumemcp",
		"approved_at: 2026-01-02T00:00:00Z",
		"phishing_warning: none",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	reqs := fc.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	approveReq := reqs[0]
	if approveReq.Method != http.MethodPost || approveReq.Path != "/v0/oauth/dcr/client-1/approve" {
		t.Errorf("approve request = %s %s", approveReq.Method, approveReq.Path)
	}
	if len(approveReq.Body) != 0 {
		t.Errorf("approve body = %q, want empty", approveReq.Body)
	}
	if approveReq.ContentType != "" {
		t.Errorf("approve Content-Type = %q, want empty (no body)", approveReq.ContentType)
	}

	exit, out, errOut = runCLI(t, fc, "--yes", "--reason", "suspicious", "oauth", "dcr", "deny", "client-1")
	if exit != exitcode.OK {
		t.Fatalf("deny exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	for _, want := range []string{
		"DCR client denied",
		"client_id: client-1",
		"status: denied",
		"deleted: true",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	reqs = fc.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2", len(reqs))
	}
	denyReq := reqs[1]
	if denyReq.Method != http.MethodPost || denyReq.Path != "/v0/oauth/dcr/client-1/deny" {
		t.Errorf("deny request = %s %s", denyReq.Method, denyReq.Path)
	}
	if denyReq.ContentType != "application/json" {
		t.Errorf("deny Content-Type = %q", denyReq.ContentType)
	}
	if string(denyReq.Body) != `{"reason":"suspicious"}` {
		t.Errorf("deny body = %q", denyReq.Body)
	}
}

func TestOAuthDCRJSON(t *testing.T) {
	st := &fakeState{dcrViews: map[string]dcrClientView{
		"client-1": {ClientID: "client-1", ClientName: "Cool Client", RegistrationStatus: "approved"},
	}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "--json", "--yes", "oauth", "dcr", "approve", "client-1")
	if exit != exitcode.OK {
		t.Fatalf("approve json exit = %d (stderr %q)", exit, errOut)
	}
	var view dcrClientView
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatalf("invalid JSON: %v: %q", err, out)
	}
	if view.ClientID != "client-1" || view.ClientName != "Cool Client" || view.RegistrationStatus != "approved" {
		t.Errorf("view = %+v", view)
	}

	exit, out, errOut = runCLI(t, fc, "--json", "--yes", "oauth", "dcr", "deny", "client-1")
	if exit != exitcode.OK {
		t.Fatalf("deny json exit = %d (stderr %q)", exit, errOut)
	}
	var res dcrDenyResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v: %q", err, out)
	}
	if res.ClientID != "client-1" || res.Status != "denied" || !res.Deleted {
		t.Errorf("deny result = %+v", res)
	}
}

func TestOAuthDCRPathEscaping(t *testing.T) {
	clientID := "cli ent+ü@x:1"
	st := &fakeState{dcrViews: map[string]dcrClientView{
		clientID: {ClientID: clientID, ClientName: "Escaped Client", RegistrationStatus: "approved"},
	}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "--yes", "oauth", "dcr", "approve", clientID)
	if exit != exitcode.OK {
		t.Fatalf("approve exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if !strings.Contains(out, "client_id: "+clientID) {
		t.Errorf("stdout = %q", out)
	}
	reqs := fc.snapshot()
	wantApprove := "/v0/oauth/dcr/" + url.PathEscape(clientID) + "/approve"
	if len(reqs) != 1 || reqs[0].Path != wantApprove {
		t.Errorf("approve path = %q, want %q", reqs[0].Path, wantApprove)
	}
	if !strings.Contains(reqs[0].Path, "%20") || !strings.Contains(reqs[0].Path, "%C3%BC") {
		t.Errorf("approve path is not escaped as expected: %q", reqs[0].Path)
	}

	exit, out, errOut = runCLI(t, fc, "--yes", "oauth", "dcr", "deny", clientID)
	if exit != exitcode.OK {
		t.Fatalf("deny exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	reqs = fc.snapshot()
	wantDeny := "/v0/oauth/dcr/" + url.PathEscape(clientID) + "/deny"
	if len(reqs) != 2 || reqs[1].Path != wantDeny {
		t.Errorf("deny path = %q, want %q", reqs[1].Path, wantDeny)
	}
	if !strings.Contains(out, "client_id: "+clientID) {
		t.Errorf("deny stdout = %q", out)
	}
}

func TestOAuthDCRInvalidClientIDSendsNoRequest(t *testing.T) {
	fc := startFakeConsole(t, mirrorServerHandler(&fakeState{}))
	bad := []string{"", "a/b", `a\b`, "..", "a..b", "bad\x1bclient", "bad\x7fclient", "bad\nclient", strings.Repeat("x", 257)}
	for _, id := range bad {
		exit, out, errOut := runCLI(t, fc, "--yes", "oauth", "dcr", "approve", id)
		if exit != exitcode.Usage {
			t.Errorf("client_id %q: exit = %d, want %d (stderr %q)", id, exit, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("client_id %q: stdout = %q", id, out)
		}
		if strings.ContainsAny(errOut, "\x1b\x7f") {
			t.Errorf("client_id %q: stderr contains raw control chars: %q", id, errOut)
		}
	}
	if len(fc.snapshot()) != 0 {
		t.Errorf("invalid client_ids must not reach the socket: %d requests", len(fc.snapshot()))
	}
}

func TestOAuthDCRInteractiveConfirmation(t *testing.T) {
	st := &fakeState{dcrViews: map[string]dcrClientView{
		"client-1": {ClientID: "client-1", ClientName: "Cool Client", RegistrationStatus: "approved"},
	}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	// Non-interactive without --yes: refused, nothing sent.
	exit, out, errOut := runCLIStdin(t, fc, "yes\n", "oauth", "dcr", "approve", "client-1")
	if exit != exitcode.Usage || out != "" {
		t.Errorf("non-interactive: exit=%d stdout=%q stderr=%q", exit, out, errOut)
	}
	if len(fc.snapshot()) != 0 {
		t.Fatalf("non-interactive confirmation must not send a request")
	}

	withTerminal(t, true)
	exit, out, errOut = runCLIStdin(t, fc, "yes\n", "oauth", "dcr", "approve", "client-1")
	if exit != exitcode.OK {
		t.Fatalf("interactive yes exit = %d, want 0 (stderr %q)", exit, errOut)
	}
	if !strings.Contains(errOut, "Approve DCR client 'client-1'?") || !strings.Contains(errOut, "Type 'yes' to confirm") {
		t.Errorf("prompt = %q", errOut)
	}
	if !strings.Contains(out, "DCR client approved") {
		t.Errorf("stdout = %q", out)
	}
	if len(fc.snapshot()) != 1 {
		t.Fatalf("requests = %d, want 1", len(fc.snapshot()))
	}

	exit, out, _ = runCLIStdin(t, fc, "no\n", "oauth", "dcr", "deny", "client-1")
	if exit != exitcode.Canceled || out != "" {
		t.Errorf("interactive decline: exit=%d stdout=%q", exit, out)
	}
	if len(fc.snapshot()) != 1 {
		t.Errorf("declined confirmation must not send a request")
	}
}

func TestNonInteractiveWithoutYesSendsNoRequest(t *testing.T) {
	fc := startFakeConsole(t, mirrorServerHandler(&fakeState{}))
	commands := [][]string{
		{"admin", "recover", "--principal", "prn-1"},
		{"oauth", "code", "approve", "12345678"},
		{"oauth", "code", "deny", "12345678"},
		{"oauth", "dcr", "approve", "client-1"},
		{"oauth", "dcr", "deny", "client-1"},
	}
	for _, args := range commands {
		exit, out, errOut := runCLIStdin(t, fc, "yes\n", args...)
		if exit != exitcode.Usage {
			t.Errorf("%v: exit = %d, want %d (stderr %q)", args, exit, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("%v: stdout = %q, want empty", args, out)
		}
		if !strings.Contains(errOut, "confirmation required") {
			t.Errorf("%v: stderr = %q", args, errOut)
		}
	}
	if len(fc.snapshot()) != 0 {
		t.Errorf("non-interactive refusal must not send requests: %d", len(fc.snapshot()))
	}
}

func TestServerAuthErrorsMapToExit3(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantCode string
	}{
		{
			name:     "401 catalog",
			status:   http.StatusUnauthorized,
			body:     `{"code":"CO_AUT201","name":"AUTHENTICATION_FAILED","http_status":401,"retryable":false,"detail":"session required"}`,
			wantCode: "CO_AUT201",
		},
		{
			name:     "403 catalog",
			status:   http.StatusForbidden,
			body:     `{"code":"CO_AUT203","name":"FORBIDDEN","http_status":403,"retryable":false,"detail":"origin check failed"}`,
			wantCode: "CO_AUT203",
		},
		{
			name:     "403 EPERM peer denied",
			status:   http.StatusForbidden,
			body:     `{"error":"EPERM","code":"EPERM","http_status":403,"detail":"peer uid is not allowed to use the console socket"}`,
			wantCode: "EPERM",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body+"\n")
			}
			fc := startFakeConsole(t, h)
			exit, out, errOut := runCLI(t, fc, "--yes", "admin", "recover", "--principal", "prn-1")
			if exit != exitcode.Auth {
				t.Errorf("exit = %d, want %d (stderr %q)", exit, exitcode.Auth, errOut)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, tc.wantCode) {
				t.Errorf("stderr = %q, want code %q", errOut, tc.wantCode)
			}
		})
	}
}

func TestServerNonAuthErrorsMapToFailure(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		code   string
	}{
		{"400 parameter invalid", http.StatusBadRequest, `{"code":"SV_REQ102","name":"REQUEST_PARAMETER_INVALID","http_status":400,"retryable":false,"detail":"acknowledge_redirect_host is required"}`, "SV_REQ102"},
		{"404 not found", http.StatusNotFound, `{"code":"SV_OAU301","name":"OAUTH_REQUEST_NOT_FOUND","http_status":404,"retryable":false,"detail":"approval request does not exist"}`, "SV_OAU301"},
		{"409 already decided", http.StatusConflict, `{"code":"SV_APR401","name":"APPROVAL_ALREADY_DECIDED","http_status":409,"retryable":false,"detail":"already decided"}`, "SV_APR401"},
		{"410 expired", http.StatusGone, `{"code":"SV_OAU302","name":"OAUTH_REQUEST_EXPIRED","http_status":410,"retryable":false,"detail":"approval code has expired"}`, "SV_OAU302"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body+"\n")
			}
			fc := startFakeConsole(t, h)
			exit, out, errOut := runCLI(t, fc, "--yes", "oauth", "code", "approve", "12345678")
			if exit != exitcode.Failure {
				t.Errorf("exit = %d, want %d (stderr %q)", exit, exitcode.Failure, errOut)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, tc.code) {
				t.Errorf("stderr = %q, want code %q", errOut, tc.code)
			}
		})
	}
}

func TestSocketMissingIntegration(t *testing.T) {
	dir, err := os.MkdirTemp("", "sctlmiss")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "absent.sock")
	if len(sock) > 107 {
		t.Fatalf("socket path is %d bytes: %s", len(sock), sock)
	}
	var stdout, stderr bytes.Buffer
	emptyEnv := func(string) string { return "" }
	exit := run([]string{"--socket", sock, "--yes", "admin", "recover", "--principal", "prn-1"},
		strings.NewReader(""), &stdout, &stderr, emptyEnv)
	if exit != exitcode.Unavailable {
		t.Errorf("exit = %d, want %d (stderr %q)", exit, exitcode.Unavailable, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "cannot connect to console socket") {
		t.Errorf("stderr = %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "hint:") || !strings.Contains(stderr.String(), "console socket was not found") {
		t.Errorf("stderr missing socket hint: %q", stderr.String())
	}
}

func TestInvalidSocketPathIntegration(t *testing.T) {
	exit, out, errOut := runWithStdin(t, []string{"--socket", "relative.sock", "--yes", "admin", "recover", "--principal", "prn-1"}, "", nil)
	if exit != exitcode.Usage {
		t.Errorf("exit = %d, want %d (stderr %q)", exit, exitcode.Usage, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "invalid socket path") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestControlCharactersFromServerAreEscaped(t *testing.T) {
	evilName := "evil\x1b[31mred\x07name"
	evilHost := "http://127.0.0.1\x1b]0;owned\x07"
	evilMsg := "\u009b31m\u202e"
	st := &fakeState{pending: []dcrClientView{{
		ClientID:      "client-evil",
		ClientName:    evilName,
		RedirectHosts: []string{evilHost},
		Scope:         "mcp:read",
		RemainingSec:  60,
		PhishingWarning: phishingWarning{
			Level:     "danger",
			Reasons:   []string{"non_loopback_redirect"},
			MessageJA: evilMsg,
		},
	}}}
	fc := startFakeConsole(t, mirrorServerHandler(st))

	exit, out, errOut := runCLI(t, fc, "oauth", "dcr", "pending")
	if exit != exitcode.OK {
		t.Fatalf("human exit = %d (stderr %q)", exit, errOut)
	}
	for _, raw := range []string{"\x1b", "\x07", "\x9b", "\u202e"} {
		if strings.Contains(out, raw) {
			t.Errorf("human output contains raw control %q: %q", raw, out)
		}
	}
	for _, want := range []string{`\x1b`, `\x07`, `\u009b`, `\u202e`} {
		if !strings.Contains(out, want) {
			t.Errorf("human output missing escaped %q:\n%s", want, out)
		}
	}

	// JSON output stays valid JSON and carries no raw control runes.
	exit, out, errOut = runCLI(t, fc, "--json", "oauth", "dcr", "pending")
	if exit != exitcode.OK {
		t.Fatalf("json exit = %d (stderr %q)", exit, errOut)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("sanitized JSON output is not valid JSON: %q", out)
	}
	for _, raw := range []string{"\x1b", "\x07", "\x1b]0;", "\x9b", "\u202e"} {
		if strings.Contains(out, raw) {
			t.Errorf("JSON output contains raw control %q: %q", raw, out)
		}
	}

	// Server error details with control characters are escaped as well.
	h := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"code":"SV_REQ102","name":"REQUEST_PARAMETER_INVALID","http_status":400,"retryable":false,"detail":"bad \u001b[31mdetail"}`+"\n")
	}
	fcErr := startFakeConsole(t, h)
	exit, out, errOut = runCLI(t, fcErr, "--yes", "oauth", "dcr", "deny", "client-1")
	if exit != exitcode.Failure {
		t.Errorf("error case exit = %d, want %d", exit, exitcode.Failure)
	}
	if out != "" {
		t.Errorf("error case stdout = %q", out)
	}
	if strings.Contains(errOut, "\x1b") || !strings.Contains(errOut, `\x1b`) {
		t.Errorf("error stderr control escaping wrong: %q", errOut)
	}

	// Decide results are escaped too.
	st2 := &fakeState{codeRedirectURI: "http://x/\x1b[2J"}
	fc2 := startFakeConsole(t, mirrorServerHandler(st2))
	exit, out, errOut = runCLI(t, fc2, "--yes", "oauth", "code", "approve", "12345678")
	if exit != exitcode.OK {
		t.Fatalf("decide exit = %d (stderr %q)", exit, errOut)
	}
	if strings.Contains(out, "\x1b") || !strings.Contains(out, `\x1b`) {
		t.Errorf("decide stdout control escaping wrong: %q", out)
	}
}

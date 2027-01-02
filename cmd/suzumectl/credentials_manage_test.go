package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/SuzumeMCP/console-cli/internal/devicekey"
	"github.com/SuzumeMCP/console-cli/internal/exitcode"
)

// credAdminFake mirrors the SuzumeMCP/server reauth and credential
// disable/delete contract.
type credAdminFake struct {
	t    *testing.T
	mu   sync.Mutex
	mode string // "rfc9421" or "dpop"

	key         *devicekey.Key
	issued      string
	consumeNext bool
	nonces      map[string]bool
	jtis        map[string]bool
	nonceIssued string
	nonceCount  int

	requests  []consoleAPIRequest
	verifyErr error

	reauthScope  string
	reauthTarget string
	reauthCode   string
	reauthCount  int

	reauthErr *apiError
	actionErr *apiError
}

func startCredAdminFake(t *testing.T, mode string) (string, *devicekey.Key, *credAdminFake, *httptest.Server) {
	t.Helper()
	dir := testKeyDir(t)
	alg := devicekey.AlgRFC9421
	if mode == "dpop" {
		alg = devicekey.AlgDPoP
	}
	key := testDeviceKey(t, dir, alg, "laptop")
	fake := &credAdminFake{
		t: t, mode: mode, key: key, issued: "rt-super-secret-token",
		nonces: map[string]bool{}, jtis: map[string]bool{},
	}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	t.Cleanup(srv.Close)
	return dir, key, fake, srv
}

func (f *credAdminFake) snapshot() []consoleAPIRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]consoleAPIRequest(nil), f.requests...)
}

func (f *credAdminFake) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, consoleAPIRequest{
		Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.Query(), Body: append([]byte(nil), body...),
	})
	var err error
	if f.mode == "dpop" {
		var info *testDPoPInfo
		info, err = verifyTestDPoP(r, f.key)
		if err == nil {
			if f.jtis[info.JTI] {
				err = errors.New("DPoP jti was already used")
			}
			f.jtis[info.JTI] = true
			if info.Nonce == "" || info.Nonce != f.nonceIssued || f.consumeNext {
				f.nonceCount++
				f.nonceIssued = fmt.Sprintf("nonce-%d", f.nonceCount)
				f.consumeNext = false
				w.Header().Set("DPoP-Nonce", f.nonceIssued)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":"CO_AUT208","name":"DPOP_NONCE_REQUIRED","http_status":401,"retryable":true,"detail":"DPoP-Nonce is required"}`))
				return
			}
			f.consumeNext = true
		}
	} else {
		var params map[string]string
		params, err = verifyTestRFC9421(r, body, f.key)
		if err == nil {
			if f.nonces[params["nonce"]] {
				err = errors.New("signature nonce was already used")
			}
			f.nonces[params["nonce"]] = true
		}
	}
	if err != nil {
		f.verifyErr = err
		writeTestJSON(w, http.StatusUnauthorized, map[string]any{
			"code": "CO_AUT207", "name": "DEVICE_SIGNATURE_INVALID", "http_status": 401,
			"retryable": false, "detail": "signature verification failed",
		})
		return
	}

	path := r.URL.EscapedPath()
	switch {
	case r.Method == http.MethodPost && path == "/console/v0/auth/reauth":
		var req struct {
			ActionScope string `json:"action_scope"`
			TargetID    string `json:"target_id"`
			MFAProof    struct {
				Method string `json:"method"`
				Code   string `json:"code"`
			} `json:"mfa_proof"`
		}
		if jerr := json.Unmarshal(body, &req); jerr != nil {
			writeOpsErr(w, &apiError{Status: 400, Code: "SV_REQ101", Name: "REQUEST_INVALID", Detail: "request body is not valid JSON"})
			return
		}
		f.reauthScope, f.reauthTarget, f.reauthCode = req.ActionScope, req.TargetID, req.MFAProof.Code
		f.reauthCount++
		if f.reauthErr != nil {
			writeOpsErr(w, f.reauthErr)
			return
		}
		// Mirror the server's single-use scope + target_id rule.
		if req.ActionScope != "admin.credential.manage" || req.TargetID == "" || req.MFAProof.Method != "totp" {
			writeOpsErr(w, &apiError{Status: 400, Code: "SV_REQ102", Name: "REQUEST_PARAMETER_INVALID", Detail: "invalid reauth request"})
			return
		}
		writeTestJSON(w, http.StatusOK, map[string]any{
			"reauth_token": f.issued, "action_scope": req.ActionScope, "target_id": req.TargetID,
			"mode": "single_use", "expires_at": 1700000300, "ttl_sec": 300,
		})
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/console/v0/auth/credentials/") && strings.HasSuffix(path, "/disable"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/console/v0/auth/credentials/"), "/disable")
		f.handleCredentialAction(w, r, id, "disabled")
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/console/v0/auth/credentials/"):
		id := strings.TrimPrefix(r.URL.Path, "/console/v0/auth/credentials/")
		f.handleCredentialAction(w, r, id, "deleted")
	default:
		writeOpsErr(w, &apiError{Status: 404, Code: "SV_REQ301", Name: "REQUEST_NOT_FOUND", Detail: "not found"})
	}
}

func (f *credAdminFake) handleCredentialAction(w http.ResponseWriter, r *http.Request, id, status string) {
	if f.actionErr != nil {
		writeOpsErr(w, f.actionErr)
		return
	}
	// Single-use admin.credential.manage token bound to target_id = id.
	if strings.TrimSpace(r.Header.Get("X-Suzume-Reauth")) != f.issued || f.reauthTarget != id || f.reauthCount != 1 {
		writeOpsErr(w, &apiError{Status: 403, Code: "CO_AUT202", Name: "REAUTH_REQUIRED", Detail: "reauth token is missing, mismatched or already used"})
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"credential_id": id, "status": status, "future_field": "kept",
	})
}

func TestCLICredentialsRevokeRFC9421Human(t *testing.T) {
	dir, key, fake, srv := startCredAdminFake(t, "rfc9421")
	oldTOTP := readTOTPCode
	readTOTPCode = func(*commandEnv) (string, error) { return "246810", nil }
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	code, out, errOut := runArgs(t, []string{"credentials", "revoke", "dk_1", "--yes",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("credentials revoke exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	for _, want := range []string{"Credential revoked", "credential_id: dk_1", "status: disabled"} {
		if !strings.Contains(out, want) {
			t.Errorf("revoke output missing %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{"246810", "rt-super-secret-token"} {
		if strings.Contains(out+errOut, secret) {
			t.Errorf("revoke output leaked %q: stdout=%q stderr=%q", secret, out, errOut)
		}
	}
	if fake.verifyErr != nil {
		t.Fatalf("signature verification failed: %v", fake.verifyErr)
	}
	reqs := fake.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2 (reauth + disable): %+v", len(reqs), reqs)
	}
	if reqs[0].Method != http.MethodPost || reqs[0].Path != "/console/v0/auth/reauth" {
		t.Errorf("request[0] = %s %s", reqs[0].Method, reqs[0].Path)
	}
	if fake.reauthScope != "admin.credential.manage" || fake.reauthTarget != "dk_1" || fake.reauthCode != "246810" {
		t.Errorf("reauth body = scope %q target %q code %q", fake.reauthScope, fake.reauthTarget, fake.reauthCode)
	}
	if reqs[1].Method != http.MethodPost || reqs[1].Path != "/console/v0/auth/credentials/dk_1/disable" {
		t.Errorf("request[1] = %s %s", reqs[1].Method, reqs[1].Path)
	}
}

func TestCLICredentialsDeleteRFC9421JSON(t *testing.T) {
	dir, key, fake, srv := startCredAdminFake(t, "rfc9421")
	oldTOTP := readTOTPCode
	readTOTPCode = func(*commandEnv) (string, error) { return "135790", nil }
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	code, out, errOut := runArgs(t, []string{"--json", "credentials", "delete", "dk_9", "--yes",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("credentials delete --json exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) || !strings.Contains(out, `"status":"deleted"`) || !strings.Contains(out, `"credential_id":"dk_9"`) {
		t.Errorf("delete --json output did not pass the server JSON through: %q", out)
	}
	for _, secret := range []string{"135790", "rt-super-secret-token"} {
		if strings.Contains(out+errOut, secret) {
			t.Errorf("delete --json output leaked %q", secret)
		}
	}
	if fake.verifyErr != nil {
		t.Fatalf("signature verification failed: %v", fake.verifyErr)
	}
	reqs := fake.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2", len(reqs))
	}
	if reqs[1].Method != http.MethodDelete || reqs[1].Path != "/console/v0/auth/credentials/dk_9" {
		t.Errorf("request[1] = %s %s", reqs[1].Method, reqs[1].Path)
	}
	if fake.reauthTarget != "dk_9" {
		t.Errorf("reauth target_id = %q, want dk_9", fake.reauthTarget)
	}
}

func TestCLICredentialsDeleteDPoPFlow(t *testing.T) {
	dir, key, fake, srv := startCredAdminFake(t, "dpop")
	oldTOTP := readTOTPCode
	readTOTPCode = func(*commandEnv) (string, error) { return "112233", nil }
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	code, out, errOut := runArgs(t, []string{"credentials", "delete", "dk_1", "--yes",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("DPoP delete exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(out, "Credential deleted") || !strings.Contains(out, "status: deleted") {
		t.Errorf("DPoP delete output = %q", out)
	}
	if strings.Contains(out+errOut, "112233") || strings.Contains(out+errOut, "rt-super-secret-token") {
		t.Error("DPoP delete output leaked a secret")
	}
	if fake.verifyErr != nil {
		t.Fatalf("DPoP verification failed: %v", fake.verifyErr)
	}
	// The DPoP 401 CO_AUT208 nonce challenge adds retry requests; the final
	// accepted request must be the delete, preceded by an accepted reauth.
	reqs := fake.snapshot()
	if len(reqs) < 2 {
		t.Fatalf("DPoP requests = %+v", reqs)
	}
	last := reqs[len(reqs)-1]
	if last.Method != http.MethodDelete || last.Path != "/console/v0/auth/credentials/dk_1" {
		t.Fatalf("last DPoP request = %s %s", last.Method, last.Path)
	}
	sawReauth := false
	for _, r := range reqs[:len(reqs)-1] {
		if r.Method == http.MethodPost && r.Path == "/console/v0/auth/reauth" {
			sawReauth = true
		}
	}
	if !sawReauth {
		t.Fatalf("DPoP reauth request missing: %+v", reqs)
	}
	if fake.reauthTarget != "dk_1" {
		t.Errorf("DPoP reauth target_id = %q, want dk_1", fake.reauthTarget)
	}
}

func TestCLICredentialsManageFailClosedWithoutYes(t *testing.T) {
	dir, key, fake, srv := startCredAdminFake(t, "rfc9421")
	oldTOTP := readTOTPCode
	totpCalled := false
	readTOTPCode = func(*commandEnv) (string, error) {
		totpCalled = true
		return "246810", nil
	}
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	// Non-interactive stdin without --yes fails closed (exit 2), before the
	// TOTP prompt and before any request.
	code, out, errOut := runWithStdin(t, []string{"credentials", "delete", "dk_1",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, "", nil)
	if code != exitcode.Usage || out != "" {
		t.Fatalf("delete without --yes exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "confirmation required") || !strings.Contains(errOut, "--yes") {
		t.Errorf("delete without --yes stderr = %q", errOut)
	}
	if totpCalled {
		t.Error("TOTP was requested before confirmation")
	}
	if len(fake.snapshot()) != 0 {
		t.Fatalf("requests were sent without confirmation: %+v", fake.snapshot())
	}

	// Interactive decline cancels with exit 5 and sends nothing.
	withTerminal(t, true)
	code, _, errOut = runWithStdin(t, []string{"credentials", "revoke", "dk_1",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, "no\n", nil)
	if code != exitcode.Canceled || totpCalled || len(fake.snapshot()) != 0 {
		t.Errorf("declined revoke exit=%d totpCalled=%v requests=%d stderr=%q", code, totpCalled, len(fake.snapshot()), errOut)
	}
	if !strings.Contains(errOut, "Revoke (disable) Console credential 'dk_1'?") {
		t.Errorf("revoke confirmation prompt = %q", errOut)
	}

	// Interactive "yes" proceeds to reauth and the action.
	code, out, errOut = runWithStdin(t, []string{"credentials", "revoke", "dk_1",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, "yes\n", nil)
	if code != exitcode.OK || !strings.Contains(out, "status: disabled") || !strings.Contains(errOut, "Type 'yes' to confirm") {
		t.Errorf("confirmed revoke exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if len(fake.snapshot()) != 2 {
		t.Errorf("confirmed revoke requests = %d, want 2", len(fake.snapshot()))
	}
}

func TestCLICredentialsManageReauthFailure(t *testing.T) {
	dir, key, fake, srv := startCredAdminFake(t, "rfc9421")
	oldTOTP := readTOTPCode
	readTOTPCode = func(*commandEnv) (string, error) { return "246810", nil }
	t.Cleanup(func() { readTOTPCode = oldTOTP })
	fake.reauthErr = &apiError{Status: 403, Code: "CO_AUT204", Name: "MFA_VERIFICATION_FAILED", Detail: "MFA verification failed"}

	code, out, errOut := runArgs(t, []string{"--json", "credentials", "delete", "dk_1", "--yes",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Auth || out != "" {
		t.Fatalf("reauth failure exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertJSONEnvelope(t, errOut, 403, "CO_AUT204")
	if strings.Contains(out+errOut, "246810") {
		t.Error("TOTP code leaked in reauth failure output")
	}
	if len(fake.snapshot()) != 1 {
		t.Errorf("requests = %d, want only the failed reauth", len(fake.snapshot()))
	}
}

func TestCLICredentialsManageReauthMismatch(t *testing.T) {
	dir, key, fake, srv := startCredAdminFake(t, "rfc9421")
	oldTOTP := readTOTPCode
	readTOTPCode = func(*commandEnv) (string, error) { return "246810", nil }
	t.Cleanup(func() { readTOTPCode = oldTOTP })
	fake.actionErr = &apiError{Status: 403, Code: "CO_AUT202", Name: "REAUTH_REQUIRED", Detail: "reauth token is missing, mismatched or already used"}

	code, out, errOut := runArgs(t, []string{"--json", "credentials", "delete", "dk_1", "--yes",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Auth || out != "" {
		t.Fatalf("reauth mismatch exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertJSONEnvelope(t, errOut, 403, "CO_AUT202")
	if strings.Contains(out+errOut, "rt-super-secret-token") {
		t.Error("reauth token leaked in error output")
	}
	if len(fake.snapshot()) != 2 {
		t.Errorf("requests = %d, want 2 (reauth + rejected delete)", len(fake.snapshot()))
	}
}

func TestCLICredentialsManageBadTOTPAndFlags(t *testing.T) {
	dir, key, fake, srv := startCredAdminFake(t, "rfc9421")
	oldTOTP := readTOTPCode
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	// Malformed TOTP is refused before any request.
	readTOTPCode = func(*commandEnv) (string, error) { return "12ab", nil }
	code, _, errOut := runArgs(t, []string{"credentials", "delete", "dk_1", "--yes",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Usage || !strings.Contains(errOut, "invalid TOTP code") {
		t.Errorf("bad TOTP exit=%d stderr=%q", code, errOut)
	}
	// Non-terminal TOTP input fails closed.
	readTOTPCode = func(*commandEnv) (string, error) {
		return "", usagef("TOTP code requires an interactive terminal (stdin is not a TTY)")
	}
	code, _, errOut = runArgs(t, []string{"credentials", "revoke", "dk_1", "--yes",
		"--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Usage || !strings.Contains(errOut, "interactive terminal") {
		t.Errorf("non-terminal TOTP exit=%d stderr=%q", code, errOut)
	}
	if len(fake.snapshot()) != 0 {
		t.Fatalf("requests were sent for invalid TOTP input: %+v", fake.snapshot())
	}

	for _, args := range [][]string{
		{"credentials", "revoke"},
		{"credentials", "revoke", "dk_1", "extra", "--yes"},
		{"credentials", "delete", "", "--yes"},
		{"credentials", "revoke", "dk_1", "--yes", "--reason", "x"},
		{"credentials", "delete", "dk_1", "--yes", "--principal", "pr_1"},
		{"credentials", "delete", "dk_1", "--yes", "--limit", "5"},
		{"credentials", "list", "--yes"},
	} {
		full := append(append([]string{}, args...), "--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir)
		if code, _, _ := runArgs(t, full, nil); code != exitcode.Usage {
			t.Errorf("%v exit=%d, want usage", args, code)
		}
	}
	if len(fake.snapshot()) != 0 {
		t.Errorf("unexpected requests after flag errors: %+v", fake.snapshot())
	}
}

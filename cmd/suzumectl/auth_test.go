package main

import (
	"encoding/json"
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

func writeTestJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func mePayload(k *devicekey.Key, authMethod string, extra map[string]any) map[string]any {
	out := map[string]any{
		"principal": map[string]any{"id": "pr_owner", "name": "owner", "kind": "owner", "is_console_admin": true},
		"session": map[string]any{
			"id": "", "auth_method": authMethod, "created_at": 1700000000,
			"last_seen_at": 1700000000, "idle_expires_at": 0, "max_expires_at": 0,
		},
		"credentials": map[string]any{
			"webauthn": []any{},
			"totp":     []any{},
			"device_keys": []any{map[string]any{
				"id": "dk_1", "type": "device_key", "label": "laptop", "alg": k.Meta.Alg,
				"key_id": k.Meta.KeyID, "jkt": k.Meta.JKT, "status": "active", "created_at": 1700000000,
			}},
		},
		"methods":   []string{authMethod},
		"preferred": authMethod,
	}
	for key, val := range extra {
		out[key] = val
	}
	return out
}

func TestCLIAuthStatusRFC9421(t *testing.T) {
	dir := testKeyDir(t)
	key := testDeviceKey(t, dir, devicekey.AlgRFC9421, "laptop")
	var mu sync.Mutex
	var verifyErr error
	var paths []string
	nonces := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		params, err := verifyTestRFC9421(r, body, key)
		if err != nil {
			verifyErr = err
		} else if nonces[params["nonce"]] {
			verifyErr = fmt.Errorf("reused nonce")
		} else {
			nonces[params["nonce"]] = true
		}
		mu.Unlock()
		if err != nil {
			writeTestJSON(w, http.StatusUnauthorized, map[string]any{
				"code": "CO_AUT207", "name": "DEVICE_SIGNATURE_INVALID", "http_status": 401,
				"retryable": false, "detail": "signature verification failed",
			})
			return
		}
		writeTestJSON(w, http.StatusOK, mePayload(key, "device_key_rfc9421", map[string]any{"extra_field": "kept"}))
	}))
	defer srv.Close()

	code, out, errOut := runArgs(t, []string{"auth", "status", "--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("auth status exit=%d stderr=%q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("auth status stderr = %q", errOut)
	}
	for _, want := range []string{
		"Authenticated",
		"principal: pr_owner (owner)",
		"auth_method: device_key_rfc9421",
		"key_id: " + key.Meta.KeyID,
		"local_key: " + key.Meta.Name,
		"device_key_id: dk_1",
		"device_key_status: active",
		"device_key_label: laptop",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("auth status output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = runArgs(t, []string{"--json", "auth", "status", "--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("auth status --json exit=%d stderr=%q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("auth status --json stderr = %q", errOut)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("auth status --json output is not JSON: %q", out)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(out), &obj); err != nil {
		t.Fatalf("decode auth status JSON: %v", err)
	}
	if obj["key_id"] != key.Meta.KeyID {
		t.Errorf("top-level key_id = %v", obj["key_id"])
	}
	sess, _ := obj["session"].(map[string]any)
	if sess["auth_method"] != "device_key_rfc9421" {
		t.Errorf("session.auth_method = %v", sess["auth_method"])
	}
	princ, _ := obj["principal"].(map[string]any)
	if princ["id"] != "pr_owner" {
		t.Errorf("principal.id = %v", princ["id"])
	}
	if obj["extra_field"] != "kept" {
		t.Errorf("unknown server field was not preserved in JSON output: %v", obj["extra_field"])
	}
	creds, _ := obj["credentials"].(map[string]any)
	dks, _ := creds["device_keys"].([]any)
	if len(dks) != 1 {
		t.Fatalf("credentials.device_keys = %v", creds["device_keys"])
	}
	dk, _ := dks[0].(map[string]any)
	if dk["key_id"] != key.Meta.KeyID || dk["id"] != "dk_1" {
		t.Errorf("credential entry = %v", dk)
	}

	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("fake server verification failed: %v", verifyErr)
	}
	if len(paths) != 2 {
		t.Fatalf("requests = %d, want 2", len(paths))
	}
	for _, p := range paths {
		if p != "GET /console/v0/auth/me" {
			t.Errorf("request = %q, want GET /console/v0/auth/me", p)
		}
	}
	if len(nonces) != 2 {
		t.Errorf("unique nonces = %d, want 2", len(nonces))
	}
}

func TestCLIAuthStatusDPoPWithNonceChallenge(t *testing.T) {
	dir := testKeyDir(t)
	key := testDeviceKey(t, dir, devicekey.AlgDPoP, "phone")
	var mu sync.Mutex
	var verifyErr error
	var proofs []*testDPoPInfo
	jtis := map[string]bool{}
	issued := ""
	consumed := false
	counter := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = body
		info, err := verifyTestDPoP(r, key)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			verifyErr = err
			writeTestJSON(w, http.StatusUnauthorized, map[string]any{
				"code": "CO_AUT206", "name": "DPOP_INVALID", "http_status": 401, "retryable": false, "detail": "bad proof",
			})
			return
		}
		if jtis[info.JTI] {
			verifyErr = fmt.Errorf("reused jti")
			writeTestJSON(w, http.StatusUnauthorized, map[string]any{"code": "CO_AUT206", "http_status": 401})
			return
		}
		jtis[info.JTI] = true
		proofs = append(proofs, info)
		if info.Nonce == "" || info.Nonce != issued || consumed {
			counter++
			issued = fmt.Sprintf("nonce-%d", counter)
			consumed = false
			w.Header().Set("DPoP-Nonce", issued)
			writeTestJSON(w, http.StatusUnauthorized, map[string]any{
				"code": "CO_AUT208", "name": "DPOP_NONCE_REQUIRED", "http_status": 401, "retryable": true,
				"detail": "DPoP-Nonce is required",
			})
			return
		}
		consumed = true
		writeTestJSON(w, http.StatusOK, mePayload(key, "device_key_dpop", nil))
	}))
	defer srv.Close()

	code, out, errOut := runArgs(t, []string{"auth", "status", "--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("DPoP auth status exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"Authenticated", "auth_method: device_key_dpop", "key_id: " + key.Meta.KeyID, "device_key_id: dk_1"} {
		if !strings.Contains(out, want) {
			t.Errorf("DPoP auth status output missing %q:\n%s", want, out)
		}
	}
	code, out, errOut = runArgs(t, []string{"--json", "auth", "status", "--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("DPoP auth status --json exit=%d stderr=%q", code, errOut)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(out), &obj); err != nil {
		t.Fatalf("DPoP auth status JSON invalid: %v", err)
	}
	sess, _ := obj["session"].(map[string]any)
	if sess["auth_method"] != "device_key_dpop" || obj["key_id"] != key.Meta.KeyID {
		t.Errorf("DPoP auth status JSON = %v", obj)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("fake DPoP server verification failed: %v", verifyErr)
	}
	// Two CLI runs × (challenge + retry) = 4 proofs.
	if len(proofs) != 4 {
		t.Fatalf("proofs = %d, want 4", len(proofs))
	}
	if proofs[0].Nonce != "" || proofs[1].Nonce != "nonce-1" || proofs[2].Nonce != "" || proofs[3].Nonce != "nonce-2" {
		t.Errorf("nonce sequence = %q %q %q %q", proofs[0].Nonce, proofs[1].Nonce, proofs[2].Nonce, proofs[3].Nonce)
	}
	if proofs[0].JTI == proofs[1].JTI {
		t.Error("retry reused the jti")
	}
	if len(jtis) != 4 {
		t.Errorf("distinct jtis = %d, want 4", len(jtis))
	}
}

func TestCLIAuthStatusDPoPRetryStopsAfterOneRetry(t *testing.T) {
	dir := testKeyDir(t)
	key := testDeviceKey(t, dir, devicekey.AlgDPoP, "phone")
	var mu sync.Mutex
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		count++
		mu.Unlock()
		w.Header().Set("DPoP-Nonce", "always-new")
		writeTestJSON(w, http.StatusUnauthorized, map[string]any{
			"code": "CO_AUT208", "name": "DPOP_NONCE_REQUIRED", "http_status": 401, "retryable": true,
			"detail": "DPoP-Nonce is invalid",
		})
	}))
	defer srv.Close()
	code, out, errOut := runArgs(t, []string{"--json", "auth", "status", "--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Auth {
		t.Fatalf("exit=%d want 3 (stdout %q stderr %q)", code, out, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if obj["code"] != "CO_AUT208" || obj["retryable"] != true {
		t.Errorf("envelope = %v", obj)
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 2 {
		t.Errorf("requests = %d, want 2 (one retry only)", count)
	}
}

func TestCLIAuthStatusErrors(t *testing.T) {
	dir := testKeyDir(t)
	key := testDeviceKey(t, dir, devicekey.AlgRFC9421, "laptop")

	// Server reports a cookie session auth_method: fail closed.
	srvMismatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if _, err := verifyTestRFC9421(r, body, key); err != nil {
			writeTestJSON(w, 401, map[string]any{"code": "CO_AUT207", "http_status": 401})
			return
		}
		writeTestJSON(w, 200, mePayload(key, "session_cookie", nil))
	}))
	defer srvMismatch.Close()
	code, out, errOut := runArgs(t, []string{"--json", "auth", "status", "--server", srvMismatch.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Failure || out != "" {
		t.Fatalf("auth_method mismatch exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "unexpected auth_method") {
		t.Errorf("auth_method mismatch detail = %q", obj["detail"])
	}

	// Server rejects the signature: exit 3 with the catalog envelope.
	srvDenied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		writeTestJSON(w, http.StatusUnauthorized, map[string]any{
			"code": "CO_AUT207", "name": "DEVICE_SIGNATURE_INVALID", "http_status": 401,
			"retryable": false, "detail": "device key is not registered",
		})
	}))
	defer srvDenied.Close()
	code, out, errOut = runArgs(t, []string{"--json", "auth", "status", "--server", srvDenied.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Auth || out != "" {
		t.Fatalf("denied status exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	obj = decodeErrorEnvelope(t, errOut)
	if obj["code"] != "CO_AUT207" || obj["http_status"] != float64(401) {
		t.Errorf("denied envelope = %v", obj)
	}

	// Usage errors.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--json", "auth", "status", "--server", "http://127.0.0.1:1", "--key-dir", dir}, "--key"},
		{[]string{"--json", "auth", "status", "--key", key.Meta.Name, "--key-dir", dir}, "--server"},
		{[]string{"--json", "auth", "status", "--server", "http://127.0.0.1:1", "--key", "missing", "--key-dir", dir}, "not found"},
		{[]string{"--json", "auth", "status", "extra", "--server", "http://127.0.0.1:1", "--key", key.Meta.Name, "--key-dir", dir}, "takes no arguments"},
		{[]string{"--json", "auth", "frobnicate"}, "unknown auth subcommand"},
		{[]string{"--json", "auth"}, "requires a subcommand"},
	} {
		code, _, errOut := runArgs(t, tc.args, nil)
		if code != exitcode.Usage {
			t.Errorf("%v: exit=%d, want 2 (stderr %q)", tc.args, code, errOut)
			continue
		}
		obj := decodeErrorEnvelope(t, errOut)
		if d, _ := obj["detail"].(string); !strings.Contains(d, tc.want) {
			t.Errorf("%v: detail=%q, want %q", tc.args, obj["detail"], tc.want)
		}
	}
}

func TestCLICredentialsList(t *testing.T) {
	dir := testKeyDir(t)
	key := testDeviceKey(t, dir, devicekey.AlgRFC9421, "laptop")
	var mu sync.Mutex
	var verifyErr error
	var paths []string
	listBody := map[string]any{
		"webauthn": []any{map[string]any{
			"id": "wa_1", "type": "webauthn", "name": "Passkey", "status": "active",
			"created_at": 1700000000, "last_used_at": 1700000100,
		}},
		"totp": []any{map[string]any{
			"id": "tp_1", "type": "totp", "name": "TOTP", "status": "active", "created_at": 1700000000,
		}},
		"device_keys": []any{map[string]any{
			"id": "dk_1", "type": "device_key", "label": "laptop", "alg": "ecdsa-p256-sha256",
			"key_id": "sha256:devkey", "jkt": "jkt-dev", "status": "active",
			"created_at": 1700000000, "last_used_at": 1700000200,
		}},
		"extra": "kept",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		_, err := verifyTestRFC9421(r, body, key)
		if err != nil {
			verifyErr = err
		}
		mu.Unlock()
		if err != nil {
			writeTestJSON(w, 401, map[string]any{"code": "CO_AUT207", "http_status": 401, "detail": "bad signature"})
			return
		}
		writeTestJSON(w, http.StatusOK, listBody)
	}))
	defer srv.Close()

	code, out, errOut := runArgs(t, []string{"credentials", "list", "--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("credentials list exit=%d stderr=%q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("credentials list stderr = %q", errOut)
	}
	for _, want := range []string{
		"Console credentials", "WebAuthn (1):", "TOTP (1):", "Device keys (1):",
		"wa_1", "Passkey", "tp_1", "TOTP", "dk_1", "laptop", "ecdsa-p256-sha256",
		"sha256:devkey", "jkt-dev", "active",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("credentials list output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = runArgs(t, []string{"--json", "credentials", "list", "--server", srv.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("credentials list --json exit=%d stderr=%q", code, errOut)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("credentials list JSON invalid: %q", out)
	}
	if !strings.Contains(out, `"extra":"kept"`) {
		t.Errorf("credentials list JSON did not preserve server fields: %s", out)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded["device_keys"].([]any)) != 1 {
		t.Errorf("decoded device_keys = %v", decoded["device_keys"])
	}

	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("fake server verification failed: %v", verifyErr)
	}
	if len(paths) != 2 || paths[0] != "GET /console/v0/auth/credentials" || paths[1] != "GET /console/v0/auth/credentials" {
		t.Errorf("requests = %v", paths)
	}
}

func TestCLICredentialsListEmptyAndErrors(t *testing.T) {
	dir := testKeyDir(t)
	key := testDeviceKey(t, dir, devicekey.AlgRFC9421, "")
	srvEmpty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		writeTestJSON(w, 200, map[string]any{"webauthn": []any{}, "totp": []any{}, "device_keys": []any{}})
	}))
	defer srvEmpty.Close()
	code, out, errOut := runArgs(t, []string{"credentials", "list", "--server", srvEmpty.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("empty credentials exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"WebAuthn (0):", "TOTP (0):", "Device keys (0):", "(none)"} {
		if !strings.Contains(out, want) {
			t.Errorf("empty credentials output missing %q:\n%s", want, out)
		}
	}

	srvDenied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		writeTestJSON(w, http.StatusForbidden, map[string]any{
			"code": "CO_AUT203", "name": "CSRF_ORIGIN_INVALID", "http_status": 403,
			"retryable": false, "detail": "forbidden",
		})
	}))
	defer srvDenied.Close()
	code, out, errOut = runArgs(t, []string{"--json", "credentials", "list", "--server", srvDenied.URL, "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Auth || out != "" {
		t.Fatalf("denied credentials exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if obj["code"] != "CO_AUT203" {
		t.Errorf("denied credentials envelope = %v", obj)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--json", "credentials", "list", "--server", "http://127.0.0.1:1", "--key-dir", dir}, "--key"},
		{[]string{"--json", "credentials", "list", "--key", key.Meta.Name, "--key-dir", dir}, "--server"},
		{[]string{"--json", "credentials"}, "requires a subcommand"},
		{[]string{"--json", "credentials", "bogus"}, "unknown credentials subcommand"},
		{[]string{"--json", "credentials", "list", "extra"}, "takes no arguments"},
	} {
		code, _, errOut := runArgs(t, tc.args, nil)
		if code != exitcode.Usage {
			t.Errorf("%v: exit=%d want 2 (stderr %q)", tc.args, code, errOut)
			continue
		}
		obj := decodeErrorEnvelope(t, errOut)
		if d, _ := obj["detail"].(string); !strings.Contains(d, tc.want) {
			t.Errorf("%v: detail=%q want %q", tc.args, obj["detail"], tc.want)
		}
	}
}

func TestJSONUsageEnvelopes(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--json", "--bogus"}, "unknown flag"},
		{[]string{"frobnicate", "--json"}, "unknown command"},
		{[]string{"--json", "help", "bogus"}, "unknown help topic"},
		{[]string{"--json", "version", "extra"}, "version takes no arguments"},
		{[]string{"--json"}, "command is required"},
		{[]string{"--json", "--json=maybe", "version"}, "invalid value"},
		{[]string{"--json=true", "no-such-command"}, "unknown command"},
	}
	for _, tc := range cases {
		code, out, errOut := runArgs(t, tc.args, nil)
		if code != exitcode.Usage {
			t.Errorf("%v: exit=%d, want 2 (stderr %q)", tc.args, code, errOut)
		}
		if out != "" {
			t.Errorf("%v: stdout=%q, want empty", tc.args, out)
		}
		if strings.Count(errOut, "\n") != 1 {
			t.Errorf("%v: stderr must be exactly one JSON line: %q", tc.args, errOut)
		}
		obj := decodeErrorEnvelope(t, errOut)
		if obj["code"] != "" || obj["http_status"] != float64(0) || obj["retryable"] != false {
			t.Errorf("%v: usage envelope = %v", tc.args, obj)
		}
		if d, _ := obj["detail"].(string); !strings.Contains(d, tc.want) {
			t.Errorf("%v: detail=%q, want %q", tc.args, obj["detail"], tc.want)
		}
		if h, _ := obj["hint"].(string); !strings.Contains(h, "suzumectl help") {
			t.Errorf("%v: hint=%q", tc.args, obj["hint"])
		}
	}

	// Without --json the human error path is unchanged.
	code, _, errOut := runArgs(t, []string{"--json=false", "--bogus"}, nil)
	if code != exitcode.Usage || !strings.Contains(errOut, "unknown flag") || strings.HasPrefix(strings.TrimSpace(errOut), "{") {
		t.Errorf("--json=false --bogus: exit=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runArgs(t, []string{"--", "--json"}, nil)
	if code != exitcode.Usage || !strings.Contains(errOut, "unknown command") || strings.HasPrefix(strings.TrimSpace(errOut), "{") {
		t.Errorf("-- --json: exit=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runArgs(t, []string{"frobnicate"}, nil)
	if code != exitcode.Usage || !strings.Contains(errOut, "unknown command") || !strings.Contains(errOut, "suzumectl help") {
		t.Errorf("plain unknown command: exit=%d stderr=%q", code, errOut)
	}
}

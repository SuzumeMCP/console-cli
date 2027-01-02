package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/SuzumeMCP/console-cli/internal/devicekey"
	"github.com/SuzumeMCP/console-cli/internal/exitcode"
)

func generateViaCLI(t *testing.T, dir, alg, label string) map[string]any {
	t.Helper()
	args := []string{"--json", "key", "generate"}
	if alg != "" {
		args = append(args, "--alg", alg)
	}
	if label != "" {
		args = append(args, "--label", label)
	}
	args = append(args, "--key-dir", dir)
	code, out, errOut := runArgs(t, args, nil)
	if code != exitcode.OK {
		t.Fatalf("key generate exit = %d, stderr %q", code, errOut)
	}
	if errOut != "" {
		t.Fatalf("key generate stderr = %q", errOut)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("key generate output is not JSON: %v (%q)", err, out)
	}
	return m
}

func TestCLIKeyGenerateListShowDelete(t *testing.T) {
	dir := testKeyDir(t)

	// Human generate (default alg rfc9421).
	code, out, errOut := runArgs(t, []string{"key", "generate", "--key-dir", dir, "--label", "laptop"}, nil)
	if code != exitcode.OK {
		t.Fatalf("generate exit = %d, stderr %q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("generate stderr = %q, want empty", errOut)
	}
	for _, want := range []string{"Device key generated", "name: rfc9421-", "alg: ecdsa-p256-sha256", "key_id: sha256:", "jkt: ", "public_key: ", "label: laptop"} {
		if !strings.Contains(out, want) {
			t.Errorf("generate output missing %q:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{"PRIVATE KEY", "private_key"} {
		if strings.Contains(out+errOut, forbidden) {
			t.Errorf("generate output leaked %q", forbidden)
		}
	}
	name := ""
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "name: "); ok {
			name = v
		}
	}
	if name == "" {
		t.Fatal("could not parse key name from generate output")
	}

	// JSON generate DPoP.
	dpop := generateViaCLI(t, dir, "dpop", "phone")
	if dpop["alg"] != "ES256" {
		t.Errorf("dpop alg = %v", dpop["alg"])
	}
	if !strings.HasPrefix(fmt.Sprint(dpop["name"]), "dpop-") {
		t.Errorf("dpop name = %v", dpop["name"])
	}
	for _, field := range []string{"name", "alg", "key_id", "jkt", "public_key", "label", "created_at"} {
		if _, ok := dpop[field]; !ok {
			t.Errorf("generate JSON missing %q: %v", field, dpop)
		}
	}
	if _, hasPrivate := dpop["private_key"]; hasPrivate {
		t.Error("generate JSON contains private_key")
	}
	if _, hasPrivate := dpop["privateKey"]; hasPrivate {
		t.Error("generate JSON contains privateKey")
	}
	// The stored private key exists with protected permissions.
	privPath := filepath.Join(dir, fmt.Sprint(dpop["name"]), "private_key.pem")
	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if strings.Contains(out, string(privBytes)) {
		t.Error("human output contained the private key file")
	}
	if fi, err := os.Lstat(privPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("private key permissions = %v, %v (want 0600)", fi.Mode().Perm(), err)
	}
	if fi, err := os.Lstat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("key dir permissions = %v, %v (want 0700)", fi.Mode().Perm(), err)
	}

	// List (human and JSON).
	code, out, errOut = runArgs(t, []string{"key", "list", "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("list exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"NAME", "ALG", "KEY_ID", "LABEL", "ID", "SERVER", "CREATED_AT", name, fmt.Sprint(dpop["name"]), "laptop", "phone"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output missing %q:\n%s", want, out)
		}
	}
	code, out, errOut = runArgs(t, []string{"--json", "key", "list", "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("list --json exit=%d stderr=%q", code, errOut)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("list JSON invalid: %v (%q)", err, out)
	}
	if len(list) != 2 {
		t.Fatalf("list JSON length = %d, want 2", len(list))
	}
	for _, k := range list {
		if _, ok := k["private_key"]; ok {
			t.Error("list JSON leaked private_key")
		}
	}
	if strings.Contains(out, "PRIVATE") || strings.Contains(out, "private_key") {
		t.Error("list JSON leaked private material")
	}

	// Empty list.
	emptyDir := testKeyDir(t)
	code, out, _ = runArgs(t, []string{"key", "list", "--key-dir", emptyDir}, nil)
	if code != exitcode.OK || out != "No device keys.\n" {
		t.Errorf("empty list: exit=%d output=%q", code, out)
	}
	code, out, _ = runArgs(t, []string{"--json", "key", "list", "--key-dir", emptyDir}, nil)
	if code != exitcode.OK || strings.TrimSpace(out) != "[]" {
		t.Errorf("empty list JSON: exit=%d output=%q", code, out)
	}

	// Show by name and by key_id.
	code, out, errOut = runArgs(t, []string{"key", "show", name, "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("show exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"Device key", "name: " + name, "alg: ecdsa-p256-sha256", "key_id: sha256:", "jkt: ", "public_key: ", "label: laptop"} {
		if !strings.Contains(out, want) {
			t.Errorf("show output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PRIVATE") {
		t.Error("show leaked private key")
	}
	code, out, _ = runArgs(t, []string{"--json", "key", "show", fmt.Sprint(dpop["key_id"]), "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("show by key_id exit=%d", code)
	}
	var shown map[string]any
	if err := json.Unmarshal([]byte(out), &shown); err != nil {
		t.Fatalf("show JSON invalid: %v", err)
	}
	if shown["key_id"] != dpop["key_id"] || shown["public_key"] != dpop["public_key"] {
		t.Errorf("show JSON mismatch: %v", shown)
	}
	code, _, errOut = runArgs(t, []string{"--json", "key", "show", "sha256:" + strings.Repeat("0", 64), "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("show unknown exit = %d, want 2", code)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "not found") {
		t.Errorf("show unknown detail = %q", obj["detail"])
	}
	code, _, _ = runArgs(t, []string{"key", "show", "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("show without ref exit = %d", code)
	}

	// Delete without --yes in non-interactive mode fails closed.
	code, _, errOut = runArgs(t, []string{"key", "delete", name, "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("delete without --yes exit = %d, want 2 (stderr %q)", code, errOut)
	}
	if !strings.Contains(errOut, "confirmation required") {
		t.Errorf("delete fail-closed stderr = %q", errOut)
	}
	if _, err := devicekey.GetMeta(dir, name); err != nil {
		t.Errorf("key was deleted without confirmation: %v", err)
	}
	// Interactive decline cancels (exit 5) and keeps the key.
	withTerminal(t, true)
	code, _, errOut = runWithStdin(t, []string{"key", "delete", name, "--key-dir", dir}, "no\n", nil)
	if code != exitcode.Canceled {
		t.Errorf("delete declined exit = %d, want 5 (stderr %q)", code, errOut)
	}
	if _, err := devicekey.GetMeta(dir, name); err != nil {
		t.Errorf("key was deleted after decline: %v", err)
	}
	// Interactive confirm deletes.
	code, out, errOut = runWithStdin(t, []string{"key", "delete", name, "--key-dir", dir}, "yes\n", nil)
	if code != exitcode.OK {
		t.Fatalf("delete confirmed exit=%d stderr=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(errOut, "Type 'yes' to confirm") {
		t.Errorf("delete prompt missing from stderr: %q", errOut)
	}
	if !strings.Contains(out, "Device key deleted") || !strings.Contains(out, name) {
		t.Errorf("delete output = %q", out)
	}
	if _, err := devicekey.GetMeta(dir, name); !errors.Is(err, devicekey.ErrNotFound) {
		t.Errorf("key still present after delete: %v", err)
	}
	// Delete with --yes in JSON mode.
	code, out, errOut = runArgs(t, []string{"--json", "key", "delete", fmt.Sprint(dpop["name"]), "--yes", "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("delete --yes exit=%d stderr=%q", code, errOut)
	}
	var del map[string]any
	if err := json.Unmarshal([]byte(out), &del); err != nil {
		t.Fatalf("delete JSON invalid: %v (%q)", err, out)
	}
	if del["deleted"] != true || del["name"] != dpop["name"] {
		t.Errorf("delete JSON = %v", del)
	}
}

func TestCLIKeyGenerateUsageErrors(t *testing.T) {
	dir := testKeyDir(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"invalid alg", []string{"key", "generate", "--alg", "rsa", "--key-dir", dir}, "invalid alg"},
		{"bad label", []string{"key", "generate", "--label", "bad\nlabel", "--key-dir", dir}, "control character"},
		{"extra arg", []string{"key", "generate", "extra", "--key-dir", dir}, "takes no arguments"},
		{"yes not valid", []string{"key", "generate", "--yes", "--key-dir", dir}, "--yes is not valid"},
		{"unknown subcommand", []string{"key", "frobnicate"}, "unknown key subcommand"},
		{"missing subcommand", []string{"key"}, "requires a subcommand"},
	}
	for _, tc := range cases {
		code, _, errOut := runArgs(t, tc.args, nil)
		if code != exitcode.Usage {
			t.Errorf("%s: exit=%d, want 2 (stderr %q)", tc.name, code, errOut)
		}
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: stderr=%q, want %q", tc.name, errOut, tc.want)
		}
	}
	// --json form.
	code, out, errOut := runArgs(t, []string{"--json", "key", "generate", "--alg", "bad", "--key-dir", dir}, nil)
	if code != exitcode.Usage || out != "" {
		t.Fatalf("--json invalid alg exit=%d stdout=%q", code, out)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "invalid alg") {
		t.Errorf("json detail = %q", obj["detail"])
	}
}

func TestCLIKeyRegisterBootstrapGuidance(t *testing.T) {
	dir := testKeyDir(t)
	gen := generateViaCLI(t, dir, "", "laptop")
	name := fmt.Sprint(gen["name"])

	code, out, errOut := runArgs(t, []string{"key", "register", "--server", "https://console.example.test", "--key", name, "--label", "laptop", "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("register guidance exit=%d stderr=%q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("register guidance stderr = %q", errOut)
	}
	for _, want := range []string{
		"not registered yet",
		name,
		"alg: ecdsa-p256-sha256",
		"key_id: " + fmt.Sprint(gen["key_id"]),
		"jkt: " + fmt.Sprint(gen["jkt"]),
		"public_key: " + fmt.Sprint(gen["public_key"]),
		"label: laptop",
		"Web Console",
		"POST /console/v0/auth/device-keys",
		"keys.manage",
		`"new"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("guidance output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out+errOut, "PRIVATE") || strings.Contains(out+errOut, "private_key") {
		t.Error("guidance leaked private key material")
	}

	// JSON guidance with a different label; the stored label is not mutated.
	code, out, errOut = runArgs(t, []string{"--json", "key", "register", "--server", "https://console.example.test", "--key", name, "--label", "workstation", "--key-dir", dir}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("register guidance --json exit=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, "PRIVATE") || strings.Contains(out, "private_key") {
		t.Error("guidance JSON leaked private key material")
	}
	var g map[string]any
	if err := json.Unmarshal([]byte(out), &g); err != nil {
		t.Fatalf("guidance JSON invalid: %v (%q)", err, out)
	}
	if g["registered"] != false || g["bootstrap_required"] != true {
		t.Errorf("guidance flags = %v", g)
	}
	if g["public_key"] != gen["public_key"] || g["key_id"] != gen["key_id"] || g["jkt"] != gen["jkt"] || g["alg"] != gen["alg"] {
		t.Errorf("guidance JSON mismatch: %v", g)
	}
	if g["label"] != "workstation" {
		t.Errorf("guidance label = %v", g["label"])
	}
	bodyMap, ok := g["request_body"].(map[string]any)
	if !ok || bodyMap["label"] != "workstation" || bodyMap["alg"] != gen["alg"] || bodyMap["public_key"] != gen["public_key"] {
		t.Errorf("request_body = %v", g["request_body"])
	}
	ins, ok := g["instructions"].([]any)
	if !ok || len(ins) == 0 {
		t.Errorf("instructions = %v", g["instructions"])
	}
	meta, err := devicekey.GetMeta(dir, name)
	if err != nil {
		t.Fatalf("GetMeta: %v", err)
	}
	if meta.Label != "laptop" {
		t.Errorf("stored label mutated by guidance: %q", meta.Label)
	}

	// Missing --server / --key.
	code, _, errOut = runArgs(t, []string{"--json", "key", "register", "--key", name, "--label", "laptop", "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("register without --server exit=%d", code)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "--server") || !strings.Contains(d, "SUZUMECTL_SERVER") {
		t.Errorf("missing server detail = %q", obj["detail"])
	}
	code, _, errOut = runArgs(t, []string{"--json", "key", "register", "--server", "https://console.example.test", "--label", "laptop", "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("register without --key exit=%d", code)
	}
	obj = decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "--key") {
		t.Errorf("missing key detail = %q", obj["detail"])
	}
	code, _, errOut = runArgs(t, []string{"--json", "key", "register", "--server", "https://console.example.test", "--key", name, "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("register without --label exit=%d", code)
	}
	obj = decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "--label") {
		t.Errorf("missing label detail = %q", obj["detail"])
	}

	// Already registered guard.
	meta.ID = "dk_already"
	meta.Server = "https://console.example.test"
	if err := devicekey.UpdateMeta(dir, meta); err != nil {
		t.Fatalf("UpdateMeta: %v", err)
	}
	code, _, errOut = runArgs(t, []string{"--json", "key", "register", "--server", "https://console.example.test", "--key", name, "--label", "laptop", "--key-dir", dir}, nil)
	if code != exitcode.Failure {
		t.Errorf("already registered exit=%d, want 1 (stderr %q)", code, errOut)
	}
	obj = decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "already registered") {
		t.Errorf("already registered detail = %q", obj["detail"])
	}
}

// registerFakeServer is a fake Console server for `key register` tests.
type registerFakeServer struct {
	mu           sync.Mutex
	mode         string // "rfc9421" or "dpop"
	authKey      *devicekey.Key
	target       devicekey.Meta
	wantLabel    string
	reauthToken  string
	newID        string
	requests     []registerRequestRecord
	nonces       map[string]bool
	jtis         map[string]bool
	verifyErr    error
	issued       string
	consumed     bool
	nonceCounter int
	overrideID   string
	overrideKey  string
	overrideJKT  string
	failReauth   bool
	failStatus   int
	failCode     string
	failDetail   string
}

type registerRequestRecord struct {
	Method string
	Path   string
	Body   string
	Header http.Header
}

type fakeRegisterRequest struct {
	Label       string `json:"label"`
	Alg         string `json:"alg"`
	PublicKey   string `json:"public_key"`
	ActionScope string `json:"action_scope"`
	TargetID    string `json:"target_id"`
	MFAProof    struct {
		Method string `json:"method"`
		Code   string `json:"code"`
	} `json:"mfa_proof"`
}

func (f *registerFakeServer) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, registerRequestRecord{Method: r.Method, Path: r.URL.Path, Body: string(body), Header: r.Header.Clone()})
	var params map[string]string
	var err error
	if f.mode == "dpop" {
		var info *testDPoPInfo
		info, err = verifyTestDPoP(r, f.authKey)
		if err == nil {
			if f.jtis[info.JTI] {
				err = errors.New("DPoP jti was already used")
			}
			f.jtis[info.JTI] = true
			if info.Nonce == "" || info.Nonce != f.issued || f.consumed {
				f.nonceCounter++
				f.issued = fmt.Sprintf("nonce-%d", f.nonceCounter)
				f.consumed = false
				w.Header().Set("DPoP-Nonce", f.issued)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":"CO_AUT208","name":"DPOP_NONCE_REQUIRED","http_status":401,"retryable":true,"detail":"DPoP-Nonce is required"}`))
				return
			}
			f.consumed = true
		}
	} else {
		params, err = verifyTestRFC9421(r, body, f.authKey)
		if err == nil {
			if f.nonces[params["nonce"]] {
				err = errors.New("signature nonce was already used")
			}
			f.nonces[params["nonce"]] = true
		}
	}
	if err != nil {
		f.verifyErr = err
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"CO_AUT207","name":"DEVICE_SIGNATURE_INVALID","http_status":401,"retryable":false,"detail":"signature verification failed"}`))
		return
	}
	var req fakeRegisterRequest
	_ = json.Unmarshal(body, &req)
	w.Header().Set("Content-Type", "application/json")
	if f.failReauth && r.URL.Path == consoleclientPathReauth {
		status := f.failStatus
		if status == 0 {
			status = http.StatusUnauthorized
		}
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"code":%q,"name":"MFA_FAILED","http_status":%d,"retryable":false,"detail":%q}`, f.failCode, status, f.failDetail)
		return
	}
	switch r.URL.Path {
	case consoleclientPathReauth:
		if r.Method != http.MethodPost || req.ActionScope != "keys.manage" || req.TargetID != "new" || req.MFAProof.Method != "totp" {
			f.verifyErr = fmt.Errorf("unexpected reauth request: %+v", req)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, `{"reauth_token":%q,"action_scope":"keys.manage","target_id":"new","mode":"single_use","expires_at":1700000300,"ttl_sec":300}`, f.reauthToken)
	case consoleclientPathDeviceKeys:
		if r.Method != http.MethodPost || r.Header.Get("X-Suzume-Reauth") != f.reauthToken {
			f.verifyErr = errors.New("missing or wrong X-Suzume-Reauth header")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"CO_AUT202","name":"REAUTH_REQUIRED","http_status":403,"retryable":false,"detail":"reauthentication required for this action"}`))
			return
		}
		if req.Label != f.wantLabel || req.Alg != f.target.Alg || req.PublicKey != f.target.PublicKey {
			f.verifyErr = fmt.Errorf("unexpected device-keys body: %+v", req)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		id := f.newID
		if f.overrideID != "" {
			id = f.overrideID
		}
		keyID := f.target.KeyID
		if f.overrideKey != "" {
			keyID = f.overrideKey
		}
		jkt := f.target.JKT
		if f.overrideJKT != "" {
			jkt = f.overrideJKT
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"id":%q,"type":"device_key","label":%q,"alg":%q,"key_id":%q,"jkt":%q,"status":"active","created_at":1700000123}`,
			id, req.Label, req.Alg, keyID, jkt)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"SV_REQ301","http_status":404,"retryable":false,"detail":"not found"}`))
	}
}

const (
	consoleclientPathReauth     = "/console/v0/auth/reauth"
	consoleclientPathDeviceKeys = "/console/v0/auth/device-keys"
)

func newRegisterFixture(t *testing.T, mode, authAlg, targetAlg string) (string, *devicekey.Key, *devicekey.Key, *registerFakeServer, *httptest.Server) {
	t.Helper()
	dir := testKeyDir(t)
	f := &registerFakeServer{
		mode:        mode,
		reauthToken: "rt-super-secret-token",
		newID:       "dk_target1",
		wantLabel:   "newlabel",
		nonces:      map[string]bool{},
		jtis:        map[string]bool{},
	}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	auth := testDeviceKey(t, dir, authAlg, "auth")
	auth.Meta.ID = "dk_auth"
	auth.Meta.Server = srv.URL
	if err := devicekey.UpdateMeta(dir, auth.Meta); err != nil {
		t.Fatalf("UpdateMeta(auth): %v", err)
	}
	target := testDeviceKey(t, dir, targetAlg, "target")
	f.authKey = auth
	f.target = target.Meta
	return dir, auth, target, f, srv
}

func TestCLIKeyRegisterRFC9421Flow(t *testing.T) {
	dir, auth, target, f, srv := newRegisterFixture(t, "rfc9421", devicekey.AlgRFC9421, devicekey.AlgDPoP)
	oldTOTP := readTOTPCode
	readTOTPCode = func(*commandEnv) (string, error) { return "246810", nil }
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	code, out, errOut := runArgs(t, []string{"--json", "key", "register", "--server", srv.URL, "--key", target.Meta.Name, "--label", "newlabel", "--auth-key", auth.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("register exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if errOut != "" {
		t.Errorf("register stderr = %q, want empty", errOut)
	}
	for _, secret := range []string{"rt-super-secret-token", "246810", "PRIVATE KEY", "private_key"} {
		if strings.Contains(out+errOut, secret) {
			t.Errorf("register output leaked %q: stdout=%q stderr=%q", secret, out, errOut)
		}
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("register JSON invalid: %v (%q)", err, out)
	}
	if res["registered"] != true || res["id"] != "dk_target1" || res["name"] != target.Meta.Name ||
		res["server"] != srv.URL || res["label"] != "newlabel" || res["alg"] != devicekey.AlgDPoP ||
		res["key_id"] != target.Meta.KeyID || res["jkt"] != target.Meta.JKT || res["status"] != "active" {
		t.Errorf("register JSON = %v", res)
	}
	if res["created_at"] != float64(1700000123) {
		t.Errorf("created_at = %v", res["created_at"])
	}

	f.mu.Lock()
	reqs := append([]registerRequestRecord(nil), f.requests...)
	verifyErr := f.verifyErr
	f.mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("fake server verification failed: %v", verifyErr)
	}
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2 (reauth + device-keys)", len(reqs))
	}
	if reqs[0].Path != consoleclientPathReauth || reqs[1].Path != consoleclientPathDeviceKeys {
		t.Errorf("request paths = %q, %q", reqs[0].Path, reqs[1].Path)
	}
	var rr fakeRegisterRequest
	if err := json.Unmarshal([]byte(reqs[0].Body), &rr); err != nil {
		t.Fatalf("reauth body invalid: %v", err)
	}
	if rr.ActionScope != "keys.manage" || rr.TargetID != "new" || rr.MFAProof.Method != "totp" || rr.MFAProof.Code != "246810" {
		t.Errorf("reauth body = %+v", rr)
	}
	var dr fakeRegisterRequest
	if err := json.Unmarshal([]byte(reqs[1].Body), &dr); err != nil {
		t.Fatalf("device-keys body invalid: %v", err)
	}
	if dr.Label != "newlabel" || dr.Alg != devicekey.AlgDPoP || dr.PublicKey != target.Meta.PublicKey {
		t.Errorf("device-keys body = %+v", dr)
	}

	// Local metadata was updated and resolves by server id.
	meta, err := devicekey.GetMeta(dir, "dk_target1")
	if err != nil {
		t.Fatalf("GetMeta by server id after register: %v", err)
	}
	if meta.Name != target.Meta.Name || meta.Server != srv.URL || meta.Label != "newlabel" || meta.ID != "dk_target1" {
		t.Errorf("updated meta = %+v", meta)
	}
	authMeta, err := devicekey.GetMeta(dir, auth.Meta.Name)
	if err != nil || authMeta.ID != "dk_auth" {
		t.Errorf("auth meta changed unexpectedly: %+v %v", authMeta, err)
	}

	// Re-registering the same key on the same server is refused locally.
	code, _, errOut = runArgs(t, []string{"--json", "key", "register", "--server", srv.URL, "--key", target.Meta.Name, "--label", "newlabel", "--auth-key", auth.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Failure {
		t.Errorf("re-register exit=%d, want 1 (stderr %q)", code, errOut)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "already registered") {
		t.Errorf("re-register detail = %q", obj["detail"])
	}

	// Human form of a successful registration against a fresh fixture.
	dir2, auth2, target2, f2, srv2 := newRegisterFixture(t, "rfc9421", devicekey.AlgRFC9421, devicekey.AlgRFC9421)
	readTOTPCode = func(*commandEnv) (string, error) { return "111222", nil }
	code, out, errOut = runArgs(t, []string{"key", "register", "--server", srv2.URL, "--key", target2.Meta.Name, "--label", "newlabel", "--auth-key", auth2.Meta.Name, "--key-dir", dir2}, nil)
	if code != exitcode.OK {
		t.Fatalf("human register exit=%d stderr=%q", code, errOut)
	}
	// The default non-echo TOTP prompt is part of stderr; the code itself must
	// never appear. With the injected stub the prompt is not written.
	for _, want := range []string{"Device key registered", "id: dk_target1", "key_id: " + target2.Meta.KeyID, "status: active", "server: " + srv2.URL} {
		if !strings.Contains(out, want) {
			t.Errorf("human register output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out+errOut, "111222") || strings.Contains(out+errOut, "rt-super-secret-token") {
		t.Error("human register leaked a secret")
	}
	f2.mu.Lock()
	if f2.verifyErr != nil {
		t.Errorf("fake server 2 verification failed: %v", f2.verifyErr)
	}
	f2.mu.Unlock()
	_ = auth2
}

func TestCLIKeyRegisterDPoPFlow(t *testing.T) {
	dir, auth, target, f, srv := newRegisterFixture(t, "dpop", devicekey.AlgDPoP, devicekey.AlgRFC9421)
	oldTOTP := readTOTPCode
	readTOTPCode = func(*commandEnv) (string, error) { return "123456", nil }
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	code, out, errOut := runArgs(t, []string{"--json", "key", "register", "--server", srv.URL, "--key", target.Meta.Name, "--label", "newlabel", "--auth-key", auth.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("DPoP register exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if strings.Contains(out+errOut, "123456") || strings.Contains(out+errOut, "rt-super-secret-token") {
		t.Error("DPoP register leaked a secret")
	}
	f.mu.Lock()
	reqs := append([]registerRequestRecord(nil), f.requests...)
	verifyErr := f.verifyErr
	f.mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("fake DPoP server verification failed: %v", verifyErr)
	}
	// Each of the two API calls needs a 401 CO_AUT208 nonce challenge + retry.
	if len(reqs) != 4 {
		t.Fatalf("requests = %d, want 4 (2 challenges + 2 retries)", len(reqs))
	}
	if reqs[0].Path != consoleclientPathReauth || reqs[1].Path != consoleclientPathReauth ||
		reqs[2].Path != consoleclientPathDeviceKeys || reqs[3].Path != consoleclientPathDeviceKeys {
		t.Errorf("request order = %q %q %q %q", reqs[0].Path, reqs[1].Path, reqs[2].Path, reqs[3].Path)
	}
	meta, err := devicekey.GetMeta(dir, "dk_target1")
	if err != nil || meta.Name != target.Meta.Name || meta.ID != "dk_target1" {
		t.Errorf("meta after DPoP register = %+v, %v", meta, err)
	}
}

func TestCLIKeyRegisterTOTPProtection(t *testing.T) {
	dir, auth, target, f, srv := newRegisterFixture(t, "rfc9421", devicekey.AlgRFC9421, devicekey.AlgRFC9421)
	oldTOTP := readTOTPCode
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	// Server rejects the TOTP proof: exit 3, JSON envelope, code never echoed.
	f.failReauth = true
	f.failCode = "CO_AUT204"
	f.failDetail = "MFA verification failed"
	readTOTPCode = func(*commandEnv) (string, error) { return "999999", nil }
	code, out, errOut := runArgs(t, []string{"--json", "key", "register", "--server", srv.URL, "--key", target.Meta.Name, "--label", "newlabel", "--auth-key", auth.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Auth {
		t.Fatalf("rejected TOTP exit=%d, want 3 (stdout %q stderr %q)", code, out, errOut)
	}
	if out != "" {
		t.Errorf("rejected TOTP stdout = %q, want empty", out)
	}
	if strings.Contains(out+errOut, "999999") {
		t.Errorf("TOTP code was echoed: %q %q", out, errOut)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if obj["code"] != "CO_AUT204" {
		t.Errorf("error envelope = %v", obj)
	}
	meta, err := devicekey.GetMeta(dir, target.Meta.Name)
	if err != nil || meta.ID != "" {
		t.Errorf("meta changed after failed reauth: %+v %v", meta, err)
	}
	f.mu.Lock()
	countAfterRejection := len(f.requests)
	f.mu.Unlock()
	if countAfterRejection != 1 {
		t.Errorf("requests after rejected reauth = %d, want 1 (no device-keys call)", countAfterRejection)
	}

	// Invalid code shape is rejected locally before any request, never echoed.
	f.failReauth = false
	readTOTPCode = func(*commandEnv) (string, error) { return "12ab", nil }
	code, out, errOut = runArgs(t, []string{"key", "register", "--server", srv.URL, "--key", target.Meta.Name, "--label", "newlabel", "--auth-key", auth.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("invalid TOTP shape exit=%d, want 2 (stderr %q)", code, errOut)
	}
	if !strings.Contains(errOut, "must be exactly 6 digits") {
		t.Errorf("invalid TOTP stderr = %q", errOut)
	}
	if strings.Contains(out+errOut, "12ab") {
		t.Errorf("invalid TOTP value was echoed: %q %q", out, errOut)
	}
	f.mu.Lock()
	if len(f.requests) != countAfterRejection {
		t.Errorf("invalid TOTP shape still sent a request")
	}
	f.mu.Unlock()

	// Default reader with a non-terminal stdin fails closed (no prompt read).
	readTOTPCode = oldTOTP
	code, out, errOut = runArgs(t, []string{"key", "register", "--server", srv.URL, "--key", target.Meta.Name, "--label", "newlabel", "--auth-key", auth.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("non-terminal TOTP exit=%d, want 2 (stderr %q)", code, errOut)
	}
	if !strings.Contains(errOut, "interactive terminal") {
		t.Errorf("non-terminal TOTP stderr = %q", errOut)
	}
	if out != "" {
		t.Errorf("non-terminal TOTP stdout = %q", out)
	}
	f.mu.Lock()
	if len(f.requests) != countAfterRejection {
		t.Errorf("non-terminal TOTP still sent a request")
	}
	f.mu.Unlock()

	// A server that returns mismatched key_id/jkt fails and leaves metadata unset.
	f.overrideKey = "sha256:" + strings.Repeat("0", 64)
	readTOTPCode = func(*commandEnv) (string, error) { return "123456", nil }
	code, _, errOut = runArgs(t, []string{"--json", "key", "register", "--server", srv.URL, "--key", target.Meta.Name, "--label", "newlabel", "--auth-key", auth.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Failure {
		t.Errorf("mismatched key_id exit=%d, want 1 (stderr %q)", code, errOut)
	}
	obj = decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "different key_id/jkt") {
		t.Errorf("mismatch detail = %q", obj["detail"])
	}
	meta, err = devicekey.GetMeta(dir, target.Meta.Name)
	if err != nil || meta.ID != "" {
		t.Errorf("meta updated despite mismatched key_id: %+v %v", meta, err)
	}
}

func TestCLIAuthKeySelectionErrors(t *testing.T) {
	dir := testKeyDir(t)
	auth := testDeviceKey(t, dir, devicekey.AlgRFC9421, "auth")
	target := testDeviceKey(t, dir, devicekey.AlgRFC9421, "target")
	auth.Meta.ID = "dk_auth"
	auth.Meta.Server = "http://127.0.0.1:1"
	if err := devicekey.UpdateMeta(dir, auth.Meta); err != nil {
		t.Fatal(err)
	}
	// Explicit auth key that is the target itself.
	code, _, errOut := runArgs(t, []string{"--json", "key", "register", "--server", "http://127.0.0.1:1", "--key", target.Meta.Name, "--label", "x", "--auth-key", target.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("self auth-key exit=%d, want 2 (stderr %q)", code, errOut)
	}
	obj := decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "different") {
		t.Errorf("self auth-key detail = %q", obj["detail"])
	}
	// Explicit auth key registered to a different server.
	code, _, errOut = runArgs(t, []string{"--json", "key", "register", "--server", "https://other.example.test", "--key", target.Meta.Name, "--label", "x", "--auth-key", auth.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("foreign auth-key exit=%d, want 2 (stderr %q)", code, errOut)
	}
	obj = decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "different server") {
		t.Errorf("foreign auth-key detail = %q", obj["detail"])
	}
	// Multiple registered candidates for the same server without --auth-key.
	auth2 := testDeviceKey(t, dir, devicekey.AlgDPoP, "auth2")
	auth2.Meta.ID = "dk_auth2"
	auth2.Meta.Server = "http://127.0.0.1:1"
	if err := devicekey.UpdateMeta(dir, auth2.Meta); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runArgs(t, []string{"--json", "key", "register", "--server", "http://127.0.0.1:1", "--key", target.Meta.Name, "--label", "x", "--key-dir", dir}, nil)
	if code != exitcode.Usage {
		t.Errorf("ambiguous auth-key exit=%d, want 2 (stderr %q)", code, errOut)
	}
	obj = decodeErrorEnvelope(t, errOut)
	if d, _ := obj["detail"].(string); !strings.Contains(d, "--auth-key") {
		t.Errorf("ambiguous auth-key detail = %q", obj["detail"])
	}
}

func TestCLIKeyRegisterAutoSelectSingleAuthKey(t *testing.T) {
	dir := testKeyDir(t)
	f := &registerFakeServer{
		mode:        "rfc9421",
		reauthToken: "rt-super-secret-token",
		newID:       "dk_target_auto",
		wantLabel:   "auto",
		nonces:      map[string]bool{},
		jtis:        map[string]bool{},
	}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	defer srv.Close()
	auth := testDeviceKey(t, dir, devicekey.AlgRFC9421, "auth")
	auth.Meta.ID = "dk_auth"
	auth.Meta.Server = srv.URL
	if err := devicekey.UpdateMeta(dir, auth.Meta); err != nil {
		t.Fatal(err)
	}
	target := testDeviceKey(t, dir, devicekey.AlgRFC9421, "target")
	f.authKey = auth
	f.target = target.Meta
	oldTOTP := readTOTPCode
	readTOTPCode = func(*commandEnv) (string, error) { return "424242", nil }
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	code, out, errOut := runArgs(t, []string{"--json", "key", "register", "--server", srv.URL, "--key", target.Meta.Name, "--label", "auto", "--key-dir", dir}, nil)
	if code != exitcode.OK {
		t.Fatalf("auto-select register exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	meta, err := devicekey.GetMeta(dir, "dk_target_auto")
	if err != nil || meta.Name != target.Meta.Name {
		t.Errorf("meta after auto-select = %+v %v", meta, err)
	}
}

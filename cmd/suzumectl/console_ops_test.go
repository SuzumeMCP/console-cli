package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/SuzumeMCP/console-cli/internal/devicekey"
	"github.com/SuzumeMCP/console-cli/internal/exitcode"
)

// ---------------------------------------------------------------- fake server

type consoleAPIRequest struct {
	Method string
	Path   string // escaped path exactly as received
	Query  url.Values
	Body   []byte
}

type apiError struct {
	Status int
	Code   string
	Name   string
	Detail string
}

type consoleAPIFake struct {
	t         *testing.T
	key       *devicekey.Key
	mu        sync.Mutex
	requests  []consoleAPIRequest
	nonces    map[string]bool
	verifyErr error
	forceErr  *apiError
}

func startConsoleAPIFake(t *testing.T, alg string) (string, *devicekey.Key, *consoleAPIFake, *httptest.Server) {
	t.Helper()
	dir := testKeyDir(t)
	key := testDeviceKey(t, dir, alg, "laptop")
	fake := &consoleAPIFake{t: t, key: key, nonces: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(fake.serveHTTP))
	t.Cleanup(srv.Close)
	return dir, key, fake, srv
}

func (f *consoleAPIFake) snapshot() []consoleAPIRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]consoleAPIRequest(nil), f.requests...)
}

func (f *consoleAPIFake) setForceErr(e *apiError) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forceErr = e
}

func (f *consoleAPIFake) verifyFailure() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.verifyErr
}

func writeOpsJSON(w http.ResponseWriter, status int, raw string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, raw)
}

func writeOpsErr(w http.ResponseWriter, e *apiError) {
	writeTestJSON(w, e.Status, map[string]any{
		"code": e.Code, "name": e.Name, "http_status": e.Status,
		"retryable": false, "detail": e.Detail,
	})
}

func (f *consoleAPIFake) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	escaped := r.URL.EscapedPath()
	params, verr := verifyTestRFC9421(r, body, f.key)
	f.mu.Lock()
	f.requests = append(f.requests, consoleAPIRequest{
		Method: r.Method, Path: escaped, Query: r.URL.Query(), Body: append([]byte(nil), body...),
	})
	if verr == nil {
		if f.nonces[params["nonce"]] {
			verr = fmt.Errorf("reused nonce")
		} else {
			f.nonces[params["nonce"]] = true
		}
	}
	if verr != nil {
		f.verifyErr = verr
	}
	forceErr := f.forceErr
	f.mu.Unlock()
	if verr != nil {
		writeOpsErr(w, &apiError{Status: 401, Code: "CO_AUT207", Name: "DEVICE_SIGNATURE_INVALID", Detail: "signature verification failed"})
		return
	}
	if forceErr != nil {
		writeOpsErr(w, forceErr)
		return
	}
	switch {
	case r.Method == http.MethodGet && escaped == "/console/v0/overview":
		writeOpsJSON(w, 200, `{"threads":12,"posts":34,"mail":5,"attachments":6,"events":7,"schema":"board","schema_version":"3","future_field":"kept"}`)
	case r.Method == http.MethodGet && escaped == "/console/v0/nodes":
		writeOpsJSON(w, 200, `[{"node_id":"nd_1","name":"pc\u001b[31m\u009b2J","platform":"windows","software":"v1.0","protocol":"0.2.0","manifest_hash":"sha256:m","group_id":"grp_1","status":"active","connection_state":"online","last_heartbeat_at":1700000100,"paired_at":1700000000,"approved_by":"pr_owner","sign":"main","sign_expires_at":1800000000,"future_field":"kept"},{"node_id":"nd_2","name":"laptop","platform":"linux","software":"v1.0","protocol":"0.2.0","group_id":"grp_2","status":"active","connection_state":"offline","paired_at":1700000001,"sign":"none"}]`)
	case r.Method == http.MethodGet && strings.HasPrefix(escaped, "/console/v0/nodes/") && escaped != "/console/v0/nodes/pairings":
		id := strings.TrimPrefix(r.URL.Path, "/console/v0/nodes/")
		payload, _ := json.Marshal(map[string]any{
			"node_id": id, "name": "pc", "platform": "windows", "software": "v1.0", "protocol": "0.2.0",
			"manifest_hash": "sha256:m", "group_id": "grp_1", "status": "active", "connection_state": "online",
			"last_heartbeat_at": 1700000100, "paired_at": 1700000000, "approved_by": "pr_owner",
			"sign": "main", "sign_expires_at": 1800000000, "future_field": "kept",
		})
		writeOpsJSON(w, 200, string(payload))
	case r.Method == http.MethodGet && escaped == "/console/v0/nodes/pairings":
		writeOpsJSON(w, 200, `[{"pairing_id":"pp_1","status":"pending","name":"node-a","platform":"linux","software":"v1.0","host":"host1","tags":["lab","gpu"],"node_id":"nd_9","mismatches":0,"has_node_key":true,"created_at":1700000000,"expires_at":1700003600,"future_field":"kept"}]`)
	case r.Method == http.MethodPost && strings.HasPrefix(escaped, "/console/v0/nodes/pairings/") && strings.HasSuffix(escaped, "/decision"):
		var req struct {
			Decision string `json:"decision"`
			Code     string `json:"code"`
		}
		_ = json.Unmarshal(body, &req)
		status := "denied"
		if req.Decision == "approve" {
			status = "approved"
		}
		payload, _ := json.Marshal(map[string]any{
			"pairing_id": "pp_1", "status": status, "name": "node-a", "platform": "linux", "software": "v1.0",
			"host": "host1", "node_id": "nd_9", "mismatches": 0, "has_node_key": true,
			"created_at": 1700000000, "expires_at": 1700003600, "decided_at": 1700001234, "decided_by": "pr_owner",
			"future_field": "kept",
		})
		writeOpsJSON(w, 200, string(payload))
	case r.Method == http.MethodGet && escaped == "/console/v0/approvals":
		writeOpsJSON(w, 200, `[{"id":"ap_1","principal_id":"ai_1","kind":"job","node_id":"nd_1","operation":"std.shell.exec","request_hash":"sha256:abc","status":"pending","created_at":1700000000,"expires_at":1700003600,"future_field":"kept"}]`)
	case r.Method == http.MethodGet && strings.HasPrefix(escaped, "/console/v0/approvals/"):
		writeOpsJSON(w, 200, `{"id":"ap_1","principal_id":"ai_1","kind":"job","node_id":"nd_1","operation":"std.shell.exec","request":{"command":"ls","args":["-l"]},"request_hash":"sha256:abc","status":"pending","created_at":1700000000,"expires_at":1700003600,"future_field":"kept"}`)
	case r.Method == http.MethodPost && strings.HasPrefix(escaped, "/console/v0/approvals/") && strings.HasSuffix(escaped, "/decision"):
		var req struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		_ = json.Unmarshal(body, &req)
		status := "denied"
		if req.Decision == "approve" {
			status = "approved"
		}
		payload, _ := json.Marshal(map[string]any{
			"id": "ap_1", "principal_id": "ai_1", "kind": "job", "node_id": "nd_1", "operation": "std.shell.exec",
			"request_hash": "sha256:abc", "status": status, "created_at": 1700000000, "expires_at": 1700003600,
			"decided_at": 1700001234, "decided_by": "pr_owner", "decision_reason": req.Reason, "future_field": "kept",
		})
		writeOpsJSON(w, 200, string(payload))
	case r.Method == http.MethodGet && escaped == "/console/v0/jobs":
		writeOpsJSON(w, 200, `{"jobs":[{"id":"jb_1","principal_id":"pr_ai","node_id":"nd_1","target_id":"tgt_1","operation":"std.shell.exec","operation_hash":"sha256:op","state":"running","live":true,"created_at":1700000000,"frame_count":3,"event_count":4,"future_field":"kept"}],"future_field":"kept"}`)
	case r.Method == http.MethodGet && strings.HasPrefix(escaped, "/console/v0/jobs/"):
		writeOpsJSON(w, 200, `{"id":"jb_1","principal_id":"pr_ai","node_id":"nd_1","target_id":"tgt_1","operation":"std.shell.exec","operation_hash":"sha256:op","args":{"cmd":"echo"},"state":"running","live":true,"result_state":"ok","result":{"exit_code":0},"created_at":1700000000,"delivered_at":1700000010,"acked_at":1700000011,"started_at":1700000012,"finished_at":1700000020,"frame_count":3,"event_count":4,"events_bytes":100,"content_total_bytes":10,"content_received_bytes":10,"screenshot_path":"/server/screenshots/nd_1/s.png","future_field":"kept"}`)
	case r.Method == http.MethodGet && escaped == "/console/v0/activity":
		writeOpsJSON(w, 200, `{"activities":[{"id":7,"ts":1700000000,"actor_type":"ai","actor_id":"ai_1","action":"job.started","target_type":"job","target_id":"jb_1","outcome":"success","request_id":"req_1","review":{"id":8,"ts":1700000001,"actor_type":"owner","actor_id":"pr_owner","decision":"flagged","note":"check"}}],"count":1,"has_more":true,"next_before_id":7,"future_field":"kept"}`)
	case r.Method == http.MethodGet && escaped == "/console/v0/audit":
		writeOpsJSON(w, 200, `{"entries":[{"id":11,"ts":1700000000,"actor_type":"cli","actor_id":"pr_1","action":"console.overview","target_type":"node","target_id":"nd_1","outcome":"denied","request_id":"req_1","detail":{"x":1}}],"count":1,"has_more":false,"future_field":"kept"}`)
	case r.Method == http.MethodGet && escaped == "/console/v0/logs":
		writeOpsJSON(w, 200, `{"logs":[{"id":"lg_1","source":"job","node_id":"nd_1","job_id":"jb_1","stream":"stderr","message":"line1\nline2\u001b[31m\u009b2J","created_at":1700000000}],"count":1,"limit":500,"future_field":"kept"}`)
	default:
		writeOpsErr(w, &apiError{Status: 404, Code: "SV_REQ301", Name: "REQUEST_NOT_FOUND", Detail: "not found"})
	}
}

// ---------------------------------------------------------------- helpers

func runConsoleCmd(t *testing.T, srvURL, dir, keyName string, args ...string) (int, string, string) {
	t.Helper()
	full := append([]string{}, args...)
	full = append(full, "--server", srvURL, "--key", keyName, "--key-dir", dir)
	return runArgs(t, full, nil)
}

func assertJSONEnvelope(t *testing.T, stderr string, wantStatus int, wantCode string) {
	t.Helper()
	trimmed := strings.TrimSpace(stderr)
	if strings.Count(trimmed, "\n") != 0 {
		t.Fatalf("--json error must be one line: %q", stderr)
	}
	var env struct {
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
		t.Fatalf("--json error is not JSON: %v (%q)", err, stderr)
	}
	if len(env.Error) != 5 {
		t.Fatalf("--json error envelope must have 5 fields: %v", env.Error)
	}
	for _, k := range []string{"code", "http_status", "retryable", "detail", "hint"} {
		if _, ok := env.Error[k]; !ok {
			t.Errorf("--json error envelope missing %q: %v", k, env.Error)
		}
	}
	if wantCode != "" && env.Error["code"] != wantCode {
		t.Errorf("error code = %v, want %q", env.Error["code"], wantCode)
	}
	if wantStatus != 0 && env.Error["http_status"] != float64(wantStatus) {
		t.Errorf("http_status = %v, want %d", env.Error["http_status"], wantStatus)
	}
}

func assertSingleRequest(t *testing.T, fake *consoleAPIFake, method, path string) consoleAPIRequest {
	t.Helper()
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("fake server signature verification failed: %v", err)
	}
	reqs := fake.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1: %+v", len(reqs), reqs)
	}
	if reqs[0].Method != method || reqs[0].Path != path {
		t.Errorf("request = %s %s, want %s %s", reqs[0].Method, reqs[0].Path, method, path)
	}
	return reqs[0]
}

// ---------------------------------------------------------------- overview

func TestCLIOverview(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "overview")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("overview exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"Overview", "threads: 12", "posts: 34", "mail: 5", "attachments: 6", "events: 7", "schema: board", "schema_version: 3"} {
		if !strings.Contains(out, want) {
			t.Errorf("overview output missing %q:\n%s", want, out)
		}
	}
	assertSingleRequest(t, fake, http.MethodGet, "/console/v0/overview")

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "overview")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("overview --json exit=%d stderr=%q", code, errOut)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(out), &obj); err != nil {
		t.Fatalf("overview --json invalid: %v (%q)", err, out)
	}
	if obj["threads"] != float64(12) || obj["future_field"] != "kept" {
		t.Errorf("overview --json = %v (unknown fields must be preserved)", obj)
	}
}

// ---------------------------------------------------------------- nodes

func TestCLINodesListAndGet(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "nodes", "list", "--all", "--group-id", "grp_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("nodes list exit=%d stderr=%q", code, errOut)
	}
	req := assertSingleRequest(t, fake, http.MethodGet, "/console/v0/nodes")
	if req.Query.Get("all") != "1" || req.Query.Get("group_id") != "grp_1" {
		t.Errorf("nodes list query = %q", req.Query.Encode())
	}
	for _, want := range []string{"Nodes (2):", "nd_1", "grp_1", "online", "nd_2", "offline"} {
		if !strings.Contains(out, want) {
			t.Errorf("nodes list output missing %q:\n%s", want, out)
		}
	}
	// Control characters from server data must never reach the terminal raw.
	if strings.ContainsAny(out, "\x1b\x9b") || !strings.Contains(out, `\x1b[31m`) || !strings.Contains(out, `\u009b2J`) {
		t.Errorf("nodes list did not escape control characters:\n%q", out)
	}
	for _, title := range []string{"NODE_ID", "NAME", "PLATFORM", "SOFTWARE", "PROTOCOL", "GROUP_ID", "STATUS", "CONNECTION_STATE", "LAST_HEARTBEAT_AT", "PAIRED_AT", "SIGN"} {
		if !strings.Contains(out, title) {
			t.Errorf("nodes list table missing column %q", title)
		}
	}

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "nodes", "list")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("nodes list --json exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) {
		t.Errorf("nodes list --json did not pass the server JSON through: %q", out)
	}

	// nodes get with a normal id.
	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "nodes", "get", "nd_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("nodes get exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"Node", "node_id: nd_1", "name: pc", "protocol: 0.2.0", "status: active", "connection_state: online", "sign: main"} {
		if !strings.Contains(out, want) {
			t.Errorf("nodes get output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "nodes", "get", "nd_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("nodes get --json exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) {
		t.Errorf("nodes get --json did not pass server JSON through: %q", out)
	}
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

func TestCLINodesGetEscapesPathSegment(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "nodes", "get", "nd 1%")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("nodes get exit=%d stderr=%q", code, errOut)
	}
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
	req := assertSingleRequest(t, fake, http.MethodGet, "/console/v0/nodes/nd%201%25")
	if req.Query.Encode() != "" {
		t.Errorf("unexpected query %q", req.Query.Encode())
	}
	if !strings.Contains(out, "node_id: nd 1%") {
		t.Errorf("nodes get output = %q", out)
	}
}

// ---------------------------------------------------------------- pairing

func TestCLIPairing(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "pairing", "list", "--status", "pending")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("pairing list exit=%d stderr=%q", code, errOut)
	}
	req := assertSingleRequest(t, fake, http.MethodGet, "/console/v0/nodes/pairings")
	if req.Query.Get("status") != "pending" {
		t.Errorf("pairing list query = %q", req.Query.Encode())
	}
	for _, want := range []string{"Pairing requests (1):", "pp_1", "pending", "node-a", "host1", "nd_9"} {
		if !strings.Contains(out, want) {
			t.Errorf("pairing list output missing %q:\n%s", want, out)
		}
	}

	// approve requires --code
	fakeBefore := len(fake.snapshot())
	code, _, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "pairing", "approve", "pp_1")
	if code != exitcode.Usage || !strings.Contains(errOut, "--code") {
		t.Fatalf("pairing approve without --code exit=%d stderr=%q", code, errOut)
	}
	for _, badCode := range []string{"BAD!", "SHORT", "ABCD-EFGH0", "ABCD-EFGU"} {
		code, _, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "pairing", "approve", "pp_1", "--code", badCode)
		if code != exitcode.Usage || !strings.Contains(errOut, "confirmation code") {
			t.Errorf("pairing approve --code %q exit=%d stderr=%q", badCode, code, errOut)
		}
	}
	if len(fake.snapshot()) != fakeBefore {
		t.Fatalf("invalid pairing approve requests were sent")
	}

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "pairing", "approve", "pp_1", "--code", "abcd-efgh")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("pairing approve exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"Pairing approved", "pairing_id: pp_1", "status: approved", "node_id: nd_9"} {
		if !strings.Contains(out, want) {
			t.Errorf("pairing approve output missing %q:\n%s", want, out)
		}
	}
	reqs := fake.snapshot()
	last := reqs[len(reqs)-1]
	if last.Method != http.MethodPost || last.Path != "/console/v0/nodes/pairings/pp_1/decision" {
		t.Fatalf("pairing approve request = %s %s", last.Method, last.Path)
	}
	var body map[string]any
	if err := json.Unmarshal(last.Body, &body); err != nil {
		t.Fatalf("pairing approve body invalid: %v", err)
	}
	if body["decision"] != "approve" || body["code"] != "abcd-efgh" {
		t.Errorf("pairing approve body = %v", body)
	}

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "pairing", "approve", "pp_1", "--code", "ABCDEFGH")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("pairing approve --json exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) || !strings.Contains(out, `"status":"approved"`) {
		t.Errorf("pairing approve --json output = %q", out)
	}

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "pairing", "deny", "pp_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("pairing deny exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "Pairing denied") || !strings.Contains(out, "status: denied") {
		t.Errorf("pairing deny output = %q", out)
	}
	reqs = fake.snapshot()
	last = reqs[len(reqs)-1]
	if last.Method != http.MethodPost || last.Path != "/console/v0/nodes/pairings/pp_1/decision" {
		t.Fatalf("pairing deny request = %s %s", last.Method, last.Path)
	}
	body = nil
	if err := json.Unmarshal(last.Body, &body); err != nil {
		t.Fatalf("pairing deny body invalid: %v", err)
	}
	if len(body) != 1 || body["decision"] != "deny" {
		t.Errorf("pairing deny body = %v, want only decision=deny", body)
	}

	// --code is not accepted for deny.
	code, _, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "pairing", "deny", "pp_1", "--code", "ABCDEFGH")
	if code != exitcode.Usage || !strings.Contains(errOut, "--code is not valid") {
		t.Errorf("pairing deny with --code exit=%d stderr=%q", code, errOut)
	}
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

// ---------------------------------------------------------------- approvals

func TestCLIApprovals(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "approvals", "list", "--status", "pending")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("approvals list exit=%d stderr=%q", code, errOut)
	}
	req := assertSingleRequest(t, fake, http.MethodGet, "/console/v0/approvals")
	if req.Query.Get("status") != "pending" {
		t.Errorf("approvals list query = %q", req.Query.Encode())
	}
	for _, want := range []string{"Approvals (1):", "ap_1", "ai_1", "std.shell.exec", "pending"} {
		if !strings.Contains(out, want) {
			t.Errorf("approvals list output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "approvals", "get", "ap_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("approvals get exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"Approval", "id: ap_1", "request_hash: sha256:abc", `request: {"command":"ls","args":["-l"]}`} {
		if !strings.Contains(out, want) {
			t.Errorf("approvals get output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "approvals", "get", "ap_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("approvals get --json exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) {
		t.Errorf("approvals get --json did not pass server JSON through: %q", out)
	}

	// approve with --reason
	fakeBefore := len(fake.snapshot())
	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "approvals", "approve", "ap_1", "--reason", "looks safe")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("approvals approve exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "Approval approved") || !strings.Contains(out, "status: approved") || !strings.Contains(out, "decision_reason: looks safe") {
		t.Errorf("approvals approve output = %q", out)
	}
	reqs := fake.snapshot()
	if len(reqs) != fakeBefore+1 {
		t.Fatalf("approvals approve requests = %d", len(reqs)-fakeBefore)
	}
	last := reqs[len(reqs)-1]
	if last.Method != http.MethodPost || last.Path != "/console/v0/approvals/ap_1/decision" {
		t.Fatalf("approvals approve request = %s %s", last.Method, last.Path)
	}
	var body map[string]any
	if err := json.Unmarshal(last.Body, &body); err != nil {
		t.Fatalf("approvals approve body invalid: %v", err)
	}
	if body["decision"] != "approve" || body["reason"] != "looks safe" {
		t.Errorf("approvals approve body = %v", body)
	}

	// deny without --reason omits the reason key
	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "approvals", "deny", "ap_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("approvals deny exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "Approval denied") || !strings.Contains(out, "status: denied") {
		t.Errorf("approvals deny output = %q", out)
	}
	reqs = fake.snapshot()
	last = reqs[len(reqs)-1]
	body = nil
	if err := json.Unmarshal(last.Body, &body); err != nil {
		t.Fatalf("approvals deny body invalid: %v", err)
	}
	if len(body) != 1 || body["decision"] != "deny" {
		t.Errorf("approvals deny body = %v, want only decision=deny", body)
	}

	// Control characters in --reason are rejected before sending.
	before := len(fake.snapshot())
	code, _, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "approvals", "deny", "ap_1", "--reason", "bad\x1breason")
	if code != exitcode.Usage || !strings.Contains(errOut, "control character") {
		t.Errorf("approvals deny --reason control exit=%d stderr=%q", code, errOut)
	}
	if len(fake.snapshot()) != before {
		t.Error("invalid --reason request was sent")
	}
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

// ---------------------------------------------------------------- jobs

func TestCLIJobs(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "jobs", "list", "--limit", "5", "--state", "running", "--node-id", "nd_1", "--principal-id", "pr_ai")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("jobs list exit=%d stderr=%q", code, errOut)
	}
	req := assertSingleRequest(t, fake, http.MethodGet, "/console/v0/jobs")
	wantQ := url.Values{"limit": {"5"}, "state": {"running"}, "node_id": {"nd_1"}, "principal_id": {"pr_ai"}}
	if req.Query.Encode() != wantQ.Encode() {
		t.Errorf("jobs list query = %q, want %q", req.Query.Encode(), wantQ.Encode())
	}
	for _, want := range []string{"Jobs (1):", "jb_1", "running", "std.shell.exec", "nd_1", "pr_ai"} {
		if !strings.Contains(out, want) {
			t.Errorf("jobs list output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "jobs", "get", "jb_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("jobs get exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"Job", "id: jb_1", "target_id: tgt_1", "state: running", "live: true", "result_state: ok", `args: {"cmd":"echo"}`, `result: {"exit_code":0}`, "screenshot_path: /server/screenshots/nd_1/s.png"} {
		if !strings.Contains(out, want) {
			t.Errorf("jobs get output missing %q:\n%s", want, out)
		}
	}
	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "jobs", "get", "jb_1")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("jobs get --json exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) {
		t.Errorf("jobs get --json did not pass server JSON through: %q", out)
	}

	// limit bounds (server rule: 1..500)
	before := len(fake.snapshot())
	for _, bad := range []string{"0", "501", "abc", "-1"} {
		code, _, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "jobs", "list", "--limit", bad)
		if code != exitcode.Usage {
			t.Errorf("jobs list --limit %q exit=%d stderr=%q", bad, code, errOut)
		}
	}
	if len(fake.snapshot()) != before {
		t.Error("invalid --limit requests were sent")
	}
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

// ---------------------------------------------------------------- activity / audit / logs

func TestCLIActivityList(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "activity", "list",
		"--actor-id", "ai_1", "--action", "job.started", "--outcome", "success",
		"--since", "100", "--until", "200", "--before-id", "9", "--limit", "10")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("activity list exit=%d stderr=%q", code, errOut)
	}
	req := assertSingleRequest(t, fake, http.MethodGet, "/console/v0/activity")
	wantQ := url.Values{
		"actor_id": {"ai_1"}, "action": {"job.started"}, "outcome": {"success"},
		"since": {"100"}, "until": {"200"}, "before_id": {"9"}, "limit": {"10"},
	}
	if req.Query.Encode() != wantQ.Encode() {
		t.Errorf("activity list query = %q, want %q", req.Query.Encode(), wantQ.Encode())
	}
	for _, want := range []string{"AI activity (count: 1, has_more: true):", "next_before_id: 7", "job.started", "ai_1", "success", "flagged"} {
		if !strings.Contains(out, want) {
			t.Errorf("activity list output missing %q:\n%s", want, out)
		}
	}
	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "activity", "list")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("activity list --json exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) {
		t.Errorf("activity list --json did not pass server JSON through: %q", out)
	}

	before := len(fake.snapshot())
	for _, bad := range [][]string{
		{"activity", "list", "--since", "-1"},
		{"activity", "list", "--since", "abc"},
		{"activity", "list", "--until", "1.5"},
		{"activity", "list", "--before-id", "-2"},
		{"activity", "list", "--limit", "501"},
		{"activity", "list", "--actor-id", "bad\x00id"},
		{"activity", "list", "--state", "running"}, // flag not valid for activity list
	} {
		if code, _, _ := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, bad...); code != exitcode.Usage {
			t.Errorf("%v exit=%d, want usage", bad, code)
		}
	}
	if len(fake.snapshot()) != before {
		t.Error("invalid activity list requests were sent")
	}
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

func TestCLIAuditList(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "audit", "list",
		"--actor-type", "cli", "--actor-id", "pr_1", "--action", "console.overview",
		"--target-type", "node", "--target-id", "nd_1", "--outcome", "denied",
		"--request-id", "req_1", "--since", "1", "--until", "2", "--before-id", "3", "--limit", "4")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("audit list exit=%d stderr=%q", code, errOut)
	}
	req := assertSingleRequest(t, fake, http.MethodGet, "/console/v0/audit")
	wantQ := url.Values{
		"actor_type": {"cli"}, "actor_id": {"pr_1"}, "action": {"console.overview"},
		"target_type": {"node"}, "target_id": {"nd_1"}, "outcome": {"denied"},
		"request_id": {"req_1"}, "since": {"1"}, "until": {"2"}, "before_id": {"3"}, "limit": {"4"},
	}
	if req.Query.Encode() != wantQ.Encode() {
		t.Errorf("audit list query = %q, want %q", req.Query.Encode(), wantQ.Encode())
	}
	for _, want := range []string{"Audit log (count: 1, has_more: false):", "console.overview", "cli", "req_1", "denied"} {
		if !strings.Contains(out, want) {
			t.Errorf("audit list output missing %q:\n%s", want, out)
		}
	}
	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "audit", "list")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("audit list --json exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) || !strings.Contains(out, `"detail":{"x":1}`) {
		t.Errorf("audit list --json did not pass server JSON through: %q", out)
	}
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

func TestCLILogsTail(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "logs", "tail",
		"--source", "job", "--node-id", "nd_1", "--job-id", "jb_1",
		"--since", "10", "--until", "20", "--limit", "600")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("logs tail exit=%d stderr=%q", code, errOut)
	}
	req := assertSingleRequest(t, fake, http.MethodGet, "/console/v0/logs")
	wantQ := url.Values{
		"source": {"job"}, "node_id": {"nd_1"}, "job_id": {"jb_1"},
		"since": {"10"}, "until": {"20"}, "limit": {"600"},
	}
	if req.Query.Encode() != wantQ.Encode() {
		t.Errorf("logs tail query = %q, want %q", req.Query.Encode(), wantQ.Encode())
	}
	for _, want := range []string{"System logs (count: 1, limit: 500):", "jb_1", "stderr", `line1\nline2`} {
		if !strings.Contains(out, want) {
			t.Errorf("logs tail output missing %q:\n%s", want, out)
		}
	}
	if strings.ContainsAny(out, "\x1b\x9b") || !strings.Contains(out, `\x1b[31m`) {
		t.Errorf("logs tail did not escape control characters:\n%q", out)
	}
	code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "logs", "tail")
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("logs tail --json exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"future_field":"kept"`) {
		t.Errorf("logs tail --json did not pass server JSON through: %q", out)
	}

	before := len(fake.snapshot())
	for _, bad := range [][]string{
		{"logs", "tail", "--limit", "0"},
		{"logs", "tail", "--limit", "-5"},
		{"logs", "tail", "--source", "bad\x1bsource"},
		{"logs", "tail", "--group-id", "grp_1"}, // not valid for logs tail
		{"logs", "list"},
	} {
		if code, _, _ := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, bad...); code != exitcode.Usage {
			t.Errorf("%v exit=%d, want usage", bad, code)
		}
	}
	if len(fake.snapshot()) != before {
		t.Error("invalid logs tail requests were sent")
	}
	if err := fake.verifyFailure(); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}

// ---------------------------------------------------------------- errors / validation

func TestCLIConsolePathValidationRejected(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	oldTOTP := readTOTPCode
	totpCalled := false
	readTOTPCode = func(*commandEnv) (string, error) {
		totpCalled = true
		return "123456", nil
	}
	t.Cleanup(func() { readTOTPCode = oldTOTP })

	badIDs := []string{"", ".", "..", "../x", "a/b", "a\\b", "bad\x00id", "bad\nid", "bad\u009bid", strings.Repeat("a", 257)}
	templates := [][]string{
		{"nodes", "get", "%ID%"},
		{"pairing", "approve", "%ID%", "--code", "ABCDEFGH"},
		{"pairing", "deny", "%ID%"},
		{"approvals", "get", "%ID%"},
		{"approvals", "approve", "%ID%"},
		{"approvals", "deny", "%ID%"},
		{"jobs", "get", "%ID%"},
		{"credentials", "revoke", "%ID%", "--yes"},
		{"credentials", "delete", "%ID%", "--yes"},
	}
	for _, tmpl := range templates {
		for _, id := range badIDs {
			args := make([]string, len(tmpl))
			for i, a := range tmpl {
				if a == "%ID%" {
					a = id
				}
				args[i] = a
			}
			code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, args...)
			if code != exitcode.Usage {
				t.Errorf("%v (id %q): exit=%d want %d (stderr %q)", tmpl, id, code, exitcode.Usage, errOut)
			}
			if out != "" {
				t.Errorf("%v (id %q): stdout = %q, want empty", tmpl, id, out)
			}
			if strings.Contains(errOut, id) && id != "" && id != "." && id != ".." {
				t.Errorf("%v (id %q): stderr echoed the rejected id: %q", tmpl, id, errOut)
			}
		}
	}
	if len(fake.snapshot()) != 0 {
		t.Errorf("requests were sent for rejected ids: %+v", fake.snapshot())
	}
	if totpCalled {
		t.Error("TOTP input was requested for a rejected id")
	}
}

func TestCLIConsoleAuthFailureExitCodes(t *testing.T) {
	dir, key, fake, srv := startConsoleAPIFake(t, devicekey.AlgRFC9421)
	for _, tc := range []struct {
		status int
		code   string
		name   string
	}{
		{401, "CO_AUT205", "CONSOLE_SESSION_REQUIRED"},
		{403, "CO_AUT201", "CONSOLE_TOKEN_FORBIDDEN"},
	} {
		fake.setForceErr(&apiError{Status: tc.status, Code: tc.code, Name: tc.name, Detail: "denied"})
		code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "overview")
		if code != exitcode.Auth {
			t.Errorf("%d: exit=%d want %d (stderr %q)", tc.status, code, exitcode.Auth, errOut)
		}
		if out != "" {
			t.Errorf("%d: stdout = %q, want empty", tc.status, out)
		}
		assertJSONEnvelope(t, errOut, tc.status, tc.code)

		code, out, errOut = runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "nodes", "list")
		if code != exitcode.Auth || out != "" || !strings.Contains(errOut, "suzumectl: ") || !strings.Contains(errOut, tc.code) {
			t.Errorf("%d human: exit=%d stdout=%q stderr=%q", tc.status, code, out, errOut)
		}
	}
	fake.setForceErr(nil)
	// Usage errors with --json also use the 5-field envelope.
	code, out, errOut := runConsoleCmd(t, srv.URL, dir, key.Meta.Name, "--json", "nodes", "get", "../x")
	if code != exitcode.Usage || out != "" {
		t.Fatalf("usage --json exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertJSONEnvelope(t, errOut, 0, "")
}

func TestCLIConsoleRequiresServerAndKey(t *testing.T) {
	code, out, errOut := runArgs(t, []string{"nodes", "list"}, nil)
	if code != exitcode.Usage || out != "" || !strings.Contains(errOut, "--key") {
		t.Errorf("missing key/server exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	code, _, errOut = runArgs(t, []string{"overview", "--server", "https://example.test"}, nil)
	if code != exitcode.Usage || !strings.Contains(errOut, "--key <name-or-key-id> is required for 'overview'") {
		t.Errorf("missing key exit=%d stderr=%q", code, errOut)
	}
	dir := testKeyDir(t)
	key := testDeviceKey(t, dir, devicekey.AlgRFC9421, "laptop")
	// Embedded credentials in --server are rejected without echoing the URL.
	code, _, errOut = runArgs(t, []string{"nodes", "list", "--server", "https://user:pass@example.test", "--key", key.Meta.Name, "--key-dir", dir}, nil)
	if code != exitcode.Usage || strings.Contains(errOut, "example.test") {
		t.Errorf("credential URL exit=%d stderr=%q", code, errOut)
	}
	for _, args := range [][]string{
		{"nodes", "list", "--status", "pending"},
		{"overview", "--yes"},
		{"overview", "extra"},
		{"pairing", "bogus"},
		{"approvals"},
		{"jobs", "bogus"},
		{"activity"},
		{"audit", "bogus"},
		{"logs"},
		{"nodes"},
	} {
		if code, _, _ := runArgs(t, args, nil); code != exitcode.Usage {
			t.Errorf("%v exit=%d, want usage", args, code)
		}
	}
}

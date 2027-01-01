//go:build !windows

package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// shortSocketPath returns a socket path under a fresh temporary directory
// that fits in sockaddr_un.sun_path. Some test environments have a long
// TMPDIR, in which case it falls back to /tmp.
func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ipc")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	p := filepath.Join(dir, "c.sock")
	if len(p) > MaxSocketPathBytes {
		_ = os.RemoveAll(dir)
		dir, err = os.MkdirTemp("/tmp", "ipc")
		if err != nil {
			t.Fatalf("MkdirTemp(/tmp): %v", err)
		}
		p = filepath.Join(dir, "c.sock")
	}
	if len(p) > MaxSocketPathBytes {
		_ = os.RemoveAll(dir)
		t.Fatalf("socket path is still too long: %d bytes", len(p))
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return p
}

// startMockServer serves h on a Unix domain socket using httptest's server
// machinery, returning the socket path.
func startMockServer(t *testing.T, h http.Handler) string {
	t.Helper()
	sock := shortSocketPath(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := httptest.NewUnstartedServer(h)
	// Replace httptest's default TCP listener with the Unix socket listener.
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		_ = os.Remove(sock)
	})
	return sock
}

func TestDefaultConstants(t *testing.T) {
	if DefaultSocketPath != "/run/suzumemcp/console.sock" {
		t.Fatalf("DefaultSocketPath = %q", DefaultSocketPath)
	}
	if MaxSocketPathBytes != 107 {
		t.Fatalf("MaxSocketPathBytes = %d", MaxSocketPathBytes)
	}
	if DefaultTimeout <= 0 {
		t.Fatalf("DefaultTimeout = %v", DefaultTimeout)
	}
	if DefaultMaxResponseBytes <= 0 {
		t.Fatalf("DefaultMaxResponseBytes = %d", DefaultMaxResponseBytes)
	}
}

func TestValidateSocketPath(t *testing.T) {
	exact107 := "/tmp/" + strings.Repeat("a", 97) + ".sock"
	exact108 := "/tmp/" + strings.Repeat("a", 98) + ".sock"
	if len(exact107) != 107 || len(exact108) != 108 {
		t.Fatalf("test path lengths wrong: %d %d", len(exact107), len(exact108))
	}
	valid := []string{
		DefaultSocketPath,
		"/tmp/suzumectl-test.sock",
		exact107,
	}
	for _, p := range valid {
		if err := ValidateSocketPath(p); err != nil {
			t.Errorf("ValidateSocketPath(%q) = %v, want nil", p, err)
		}
	}
	invalid := []string{
		"",
		"run/suzumemcp/console.sock",
		"./console.sock",
		"../console.sock",
		"/",
		exact108,
		DefaultSocketPath + "\x00",
		DefaultSocketPath + "\n",
		"/run//suzumemcp/console.sock",
		"/run/suzumemcp/../console.sock",
		"/run/./console.sock",
		"/run/suzumemcp/console.sock/",
		"/run/suzu memcp/console.sock",
		"/run/suzumemcp/console\tsock",
	}
	for _, p := range invalid {
		err := ValidateSocketPath(p)
		if err == nil {
			t.Errorf("ValidateSocketPath(%q) = nil, want error", p)
			continue
		}
		if !stderrors.Is(err, ErrInvalidSocketPath) {
			t.Errorf("ValidateSocketPath(%q) = %v, want ErrInvalidSocketPath", p, err)
		}
	}
}

func TestNewClientRejectsInvalidPath(t *testing.T) {
	for _, p := range []string{"", "relative.sock", "/tmp/a b.sock"} {
		c, err := NewClient(p)
		if err == nil || c != nil {
			t.Errorf("NewClient(%q) = (%v, %v), want error", p, c, err)
			continue
		}
		if !stderrors.Is(err, ErrInvalidSocketPath) {
			t.Errorf("NewClient(%q) error = %v, want ErrInvalidSocketPath", p, err)
		}
	}
}

func TestNewClientDefaults(t *testing.T) {
	c, err := NewClient(DefaultSocketPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()
	if c.SocketPath() != DefaultSocketPath {
		t.Errorf("SocketPath = %q", c.SocketPath())
	}
	if c.Timeout() != DefaultTimeout {
		t.Errorf("Timeout = %v, want %v", c.Timeout(), DefaultTimeout)
	}
	if c.MaxResponseBytes() != DefaultMaxResponseBytes {
		t.Errorf("MaxResponseBytes = %d, want %d", c.MaxResponseBytes(), DefaultMaxResponseBytes)
	}

	c2, err := NewClientWithOptions(Options{SocketPath: "/tmp/x.sock", Timeout: 2 * time.Second, MaxResponseBytes: 10})
	if err != nil {
		t.Fatalf("NewClientWithOptions: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if c2.Timeout() != 2*time.Second || c2.MaxResponseBytes() != 10 {
		t.Errorf("options not applied: timeout=%v max=%d", c2.Timeout(), c2.MaxResponseBytes())
	}
}

func TestGetJSON(t *testing.T) {
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %q, want GET", r.Method)
		}
		if r.URL.Path != "/v0/ping" || r.URL.RawQuery != "a=b" {
			t.Errorf("url = %q?%q", r.URL.Path, r.URL.RawQuery)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept = %q", got)
		}
		if got := r.Header.Get("User-Agent"); got != "suzumectl" {
			t.Errorf("User-Agent = %q", got)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"ok":true,"n":3}`+"\n")
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	resp, err := c.Get(context.Background(), "/v0/ping?a=b")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !resp.OK() {
		t.Fatalf("status = %d ok=%v", resp.StatusCode, resp.OK())
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
	var out struct {
		OK bool `json:"ok"`
		N  int  `json:"n"`
	}
	if err := resp.DecodeJSON(&out); err != nil {
		t.Fatalf("DecodeJSON: %v", err)
	}
	if !out.OK || out.N != 3 {
		t.Errorf("decoded = %+v", out)
	}
}

func TestPostJSON(t *testing.T) {
	var mu sync.Mutex
	var gotBody []byte
	var gotCT, gotMethod string
	captured := func() ([]byte, string, string) {
		mu.Lock()
		defer mu.Unlock()
		return append([]byte(nil), gotBody...), gotCT, gotMethod
	}
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotMethod = r.Method
		gotCT = r.Header.Get("Content-Type")
		gotBody = body
		mu.Unlock()
		switch r.URL.Path {
		case "/v0/oauth/code/approve":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"request_id":"oar_1","approved":true}`)
		case "/v0/oauth/dcr/c1/approve":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"client_id":"c1","status":"approved"}`)
		case "/v0/raw":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	type approveReq struct {
		Code string `json:"code"`
	}
	resp, err := c.Post(context.Background(), "/v0/oauth/code/approve", approveReq{Code: "12345678"})
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	body, ct, method := captured()
	if method != http.MethodPost {
		t.Errorf("method = %q", method)
	}
	if ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if string(body) != `{"code":"12345678"}` {
		t.Errorf("body = %q", body)
	}
	var out struct {
		RequestID string `json:"request_id"`
		Approved  bool   `json:"approved"`
	}
	if err := resp.DecodeJSON(&out); err != nil {
		t.Fatalf("DecodeJSON: %v", err)
	}
	if out.RequestID != "oar_1" || !out.Approved {
		t.Errorf("decoded = %+v", out)
	}

	// Nil payload: no body, no Content-Type.
	resp, err = c.Post(context.Background(), "/v0/oauth/dcr/c1/approve", nil)
	if err != nil {
		t.Fatalf("Post nil: %v", err)
	}
	body, ct, _ = captured()
	if len(body) != 0 {
		t.Errorf("nil payload body = %q, want empty", body)
	}
	if ct != "" {
		t.Errorf("nil payload Content-Type = %q, want empty", ct)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}

	// Raw JSON payload is passed through.
	if _, err := c.Post(context.Background(), "/v0/raw", json.RawMessage(`{"reason":"no"}`)); err != nil {
		t.Fatalf("Post raw: %v", err)
	}
	body, _, _ = captured()
	if string(body) != `{"reason":"no"}` {
		t.Errorf("raw body = %q", body)
	}
	// Invalid raw JSON is rejected locally before sending.
	if _, err := c.Post(context.Background(), "/v0/raw", json.RawMessage(`{bad`)); err == nil {
		t.Errorf("Post invalid raw JSON: want error")
	}
	if _, err := c.Post(context.Background(), "/v0/raw", []byte(`not json`)); err == nil {
		t.Errorf("Post invalid []byte JSON: want error")
	}
}

func TestServerErrorCatalogShape(t *testing.T) {
	body := `{"code":"SV_REQ101","name":"REQUEST_INVALID","layer":"request","http_status":400,"retryable":false,"detail":"request body is required"}` + "\n"
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, body)
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	resp, err := c.Post(context.Background(), "/v0/admin/recover", nil)
	if err == nil {
		t.Fatal("Post: want ServerError")
	}
	var se *ServerError
	if !stderrors.As(err, &se) {
		t.Fatalf("error is %T (%v), want *ServerError", err, err)
	}
	if resp == nil || resp.StatusCode != http.StatusBadRequest || resp.OK() {
		t.Errorf("response = %+v", resp)
	}
	if se.StatusCode != 400 || se.HTTPStatus != 400 {
		t.Errorf("status = %d / http_status = %d", se.StatusCode, se.HTTPStatus)
	}
	if se.Code != "SV_REQ101" || se.Name != "REQUEST_INVALID" {
		t.Errorf("code/name = %q/%q", se.Code, se.Name)
	}
	if se.Detail != "request body is required" || se.Message != "request body is required" {
		t.Errorf("detail/message = %q/%q", se.Detail, se.Message)
	}
	if se.Retryable == nil || *se.Retryable {
		t.Errorf("retryable = %v, want false", se.Retryable)
	}
	if string(se.Raw) != body {
		t.Errorf("Raw = %q, want %q", se.Raw, body)
	}
	if !strings.Contains(se.Error(), "SV_REQ101") || !strings.Contains(se.Error(), "HTTP 400") {
		t.Errorf("Error() = %q", se.Error())
	}
	if stderrors.Is(err, ErrAuth) {
		t.Errorf("400 error must not match ErrAuth")
	}
}

func TestServerErrorNestedEnvelope(t *testing.T) {
	body := `{"error":{"code":"CO_AUT201","message":"login required"}}`
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, body)
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	_, err = c.Get(context.Background(), "/v0/anything")
	var se *ServerError
	if !stderrors.As(err, &se) {
		t.Fatalf("error = %v, want *ServerError", err)
	}
	if se.Code != "CO_AUT201" || se.Message != "login required" {
		t.Errorf("code/message = %q/%q", se.Code, se.Message)
	}
	if string(se.Raw) != body {
		t.Errorf("Raw = %q, want %q", se.Raw, body)
	}
	if !stderrors.Is(err, ErrAuth) {
		t.Errorf("401 error should match ErrAuth")
	}
}

func TestServerErrorPeerDenied(t *testing.T) {
	body := `{"error":"EPERM","code":"EPERM","http_status":403,"detail":"peer uid is not allowed to use the console socket"}` + "\n"
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, body)
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	_, err = c.Get(context.Background(), "/v0/oauth/dcr/pending")
	var se *ServerError
	if !stderrors.As(err, &se) {
		t.Fatalf("error = %v, want *ServerError", err)
	}
	if se.Code != "EPERM" || se.HTTPStatus != http.StatusForbidden || se.Detail != "peer uid is not allowed to use the console socket" {
		t.Errorf("parsed = %+v", se)
	}
	if string(se.Raw) != body {
		t.Errorf("Raw = %q, want %q", se.Raw, body)
	}
	if !stderrors.Is(err, ErrAuth) {
		t.Errorf("EPERM/403 error should match ErrAuth")
	}
}

func TestServerErrorNonJSONBody(t *testing.T) {
	body := "<html>bad gateway</html>"
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, body)
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	_, err = c.Get(context.Background(), "/v0/x")
	var se *ServerError
	if !stderrors.As(err, &se) {
		t.Fatalf("error = %v, want *ServerError", err)
	}
	if se.StatusCode != http.StatusBadGateway || string(se.Raw) != body || se.Code != "" {
		t.Errorf("parsed = %+v", se)
	}
	if !strings.Contains(se.Error(), "502") {
		t.Errorf("Error() = %q", se.Error())
	}
}

func TestResponseTooLarge(t *testing.T) {
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("x", 200)+`"}`)
	}))
	c, err := NewClientWithOptions(Options{SocketPath: sock, MaxResponseBytes: 32})
	if err != nil {
		t.Fatalf("NewClientWithOptions: %v", err)
	}
	defer func() { _ = c.Close() }()

	resp, err := c.Get(context.Background(), "/v0/big")
	if err == nil {
		t.Fatal("Get: want error")
	}
	if resp != nil {
		t.Errorf("resp = %+v, want nil", resp)
	}
	if !stderrors.Is(err, ErrResponseTooLarge) {
		t.Errorf("error = %v, want ErrResponseTooLarge", err)
	}
}

func TestTimeout(t *testing.T) {
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	c, err := NewClientWithOptions(Options{SocketPath: sock, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewClientWithOptions: %v", err)
	}
	defer func() { _ = c.Close() }()

	start := time.Now()
	_, err = c.Get(context.Background(), "/v0/slow")
	if err == nil {
		t.Fatal("Get: want timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("timeout took %v, want about 100ms", elapsed)
	}
	if !stderrors.Is(err, ErrUnavailable) {
		t.Errorf("error = %v, want ErrUnavailable", err)
	}
	if stderrors.Is(err, context.Canceled) {
		t.Errorf("timeout must not match context.Canceled: %v", err)
	}
}

func TestSocketMissing(t *testing.T) {
	sock := shortSocketPath(t) // not listened on
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	_, err = c.Get(context.Background(), "/v0/oauth/dcr/pending")
	if err == nil {
		t.Fatal("Get: want error for missing socket")
	}
	if !stderrors.Is(err, ErrUnavailable) {
		t.Errorf("error = %v, want ErrUnavailable", err)
	}
	if !stderrors.Is(err, os.ErrNotExist) || !IsSocketMissing(err) {
		t.Errorf("error = %v, want missing-socket (os.ErrNotExist)", err)
	}
	var te *TransportError
	if !stderrors.As(err, &te) {
		t.Fatalf("error is %T, want *TransportError", err)
	}
	if te.Op != "dial" || te.Path != sock {
		t.Errorf("TransportError = %+v", te)
	}
	if stderrors.Is(err, ErrAuth) {
		t.Errorf("missing socket must not match ErrAuth")
	}
	if !strings.Contains(err.Error(), sock) {
		t.Errorf("error text %q should name the socket path", err.Error())
	}
}

func TestContextCanceled(t *testing.T) {
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.Get(ctx, "/v0/slow")
	if !stderrors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestInvalidRequestPath(t *testing.T) {
	c, err := NewClient(DefaultSocketPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	bad := []string{
		"",
		"v0/oauth/dcr/pending",
		"//evil.example/v0/x",
		"/v0/x\r\nX-Injected: 1",
		"/v0/x y",
		"/v0/x\ty",
		"/v0/x#frag",
		"/v0/x\x00",
	}
	for _, p := range bad {
		resp, err := c.Get(context.Background(), p)
		if resp != nil {
			t.Errorf("Get(%q) returned response %+v, want nil", p, resp)
		}
		if err == nil {
			t.Errorf("Get(%q) = nil error, want ErrInvalidRequestPath", p)
			continue
		}
		if !stderrors.Is(err, ErrInvalidRequestPath) {
			t.Errorf("Get(%q) = %v, want ErrInvalidRequestPath", p, err)
		}
	}
}

func TestDecodeJSONRejectsTrailingAndEmpty(t *testing.T) {
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/trailing":
			_, _ = io.WriteString(w, `{"a":1} {"b":2}`)
		case "/empty":
			w.WriteHeader(http.StatusOK)
		default:
			_, _ = io.WriteString(w, `{"a":1}`)
		}
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	resp, err := c.Get(context.Background(), "/trailing")
	if err != nil {
		t.Fatalf("Get trailing: %v", err)
	}
	var v map[string]any
	if err := resp.DecodeJSON(&v); err == nil {
		t.Errorf("DecodeJSON trailing: want error")
	}

	resp, err = c.Get(context.Background(), "/empty")
	if err != nil {
		t.Fatalf("Get empty: %v", err)
	}
	if err := resp.DecodeJSON(&v); err == nil {
		t.Errorf("DecodeJSON empty: want error")
	}

	resp, err = c.Get(context.Background(), "/ok")
	if err != nil {
		t.Fatalf("Get ok: %v", err)
	}
	if err := resp.DecodeJSON(&v); err != nil || v["a"] == nil {
		t.Errorf("DecodeJSON ok = %v, %v", v, err)
	}

	var nilResp *Response
	if err := nilResp.DecodeJSON(&v); err == nil {
		t.Errorf("DecodeJSON on nil response: want error")
	}
	if nilResp.OK() {
		t.Errorf("OK on nil response = true")
	}
}

func TestTransportErrorUnwrap(t *testing.T) {
	base := stderrors.New("boom")
	err := &TransportError{Path: "/tmp/x.sock", Op: "dial", Err: base}
	if !stderrors.Is(err, ErrUnavailable) || !stderrors.Is(err, base) {
		t.Errorf("TransportError matching failed: %v", err)
	}
	if !strings.Contains(err.Error(), "/tmp/x.sock") || !strings.Contains(err.Error(), "boom") {
		t.Errorf("Error() = %q", err.Error())
	}
	var nilErr *TransportError
	if nilErr.Error() == "" || nilErr.Unwrap() != nil {
		t.Errorf("nil TransportError methods misbehaved")
	}
	var nilSE *ServerError
	if nilSE.Error() == "" || nilSE.Is(ErrAuth) {
		t.Errorf("nil ServerError methods misbehaved")
	}
}

// TestMockServerIsRealHTTP confirms the mock serves HTTP/1.1 over the Unix
// socket (the same shape as server internal/consoleipc) by hitting it with a
// raw client from the net/http package.
func TestMockServerIsRealHTTP(t *testing.T) {
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"proto":"`+r.Proto+`"}`)
	}))
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}
	hc := &http.Client{Transport: tr}
	defer tr.CloseIdleConnections()
	resp, err := hc.Get("http://unix/v0/ping")
	if err != nil {
		t.Fatalf("raw GET: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		Proto string `json:"proto"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Proto != "HTTP/1.1" {
		t.Errorf("proto = %q, want HTTP/1.1", out.Proto)
	}
}

// TestClientRejectsNon2xxAsError keeps a compile-time-style check that the
// error preserves arbitrary extra fields via Raw.
func TestServerErrorPreservesUnknownFields(t *testing.T) {
	body := `{"code":"SV_REQ402","name":"PRECONDITION_FAILED","http_status":412,"retryable":false,"detail":"version mismatch","location":"/api/v0/meta","extra":{"nested":true}}`
	sock := startMockServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPreconditionFailed)
		_, _ = io.WriteString(w, body)
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	_, err = c.Get(context.Background(), "/v0/x")
	var se *ServerError
	if !stderrors.As(err, &se) {
		t.Fatalf("error = %v, want *ServerError", err)
	}
	if string(se.Raw) != body || !bytes.Equal(se.Raw, []byte(body)) {
		t.Errorf("Raw lost data: %q", se.Raw)
	}
	var m map[string]any
	if jerr := json.Unmarshal(se.Raw, &m); jerr != nil || m["extra"] == nil {
		t.Errorf("Raw is not the complete original JSON: %v, %v", m, jerr)
	}
	if se.Code != "SV_REQ402" || se.Name != "PRECONDITION_FAILED" || se.HTTPStatus != 412 {
		t.Errorf("parsed = %+v", se)
	}
	if se.Detail != "version mismatch" {
		t.Errorf("Detail = %q", se.Detail)
	}
}

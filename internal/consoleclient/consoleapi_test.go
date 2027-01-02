package consoleclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/SuzumeMCP/console-cli/internal/devicekey"
)

func TestValidatePathID(t *testing.T) {
	valid := []string{"nd_1", "dk_0123456789abcdef", "a.b-c_d", "ノード1", strings.Repeat("a", MaxPathIDBytes)}
	for _, id := range valid {
		if err := ValidatePathID(id); err != nil {
			t.Errorf("ValidatePathID(%q) = %v, want nil", id, err)
		}
	}
	invalid := []string{
		"", ".", "..", "a..b", "../etc", "a/b", "a\\b", "bad\x00id", "bad\nid",
		"bad\x1fid", "bad\x7fid", "bad\u009bid", "bad\u0085id", "bad\xffid",
		strings.Repeat("a", MaxPathIDBytes+1),
	}
	for _, id := range invalid {
		if err := ValidatePathID(id); err == nil {
			t.Errorf("ValidatePathID(%q) = nil, want error", id)
		}
	}
	// The rejected value must never be echoed in the error message.
	secret := "secret/../token"
	err := ValidatePathID(secret)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("ValidatePathID error = %v, must not echo the id", err)
	}
}

func TestSegmentPathEscapesID(t *testing.T) {
	got, err := SegmentPath(PathNodes, "a b%?#")
	if err != nil {
		t.Fatalf("SegmentPath: %v", err)
	}
	want := "/console/v0/nodes/a%20b%25%3F%23"
	if got != want {
		t.Errorf("SegmentPath = %q, want %q", got, want)
	}
	got, err = SegmentActionPath(PathCredentials, "dk_1", "disable")
	if err != nil {
		t.Fatalf("SegmentActionPath: %v", err)
	}
	if got != "/console/v0/auth/credentials/dk_1/disable" {
		t.Errorf("SegmentActionPath = %q", got)
	}
	if _, err := SegmentPath("console/v0/nodes", "x"); err == nil {
		t.Error("SegmentPath accepted a base without leading '/'")
	}
	if _, err := SegmentPath(PathNodes, "../x"); err == nil {
		t.Error("SegmentPath accepted a traversal id")
	}
	if _, err := SegmentActionPath(PathCredentials, "dk_1", "bad/action"); err == nil {
		t.Error("SegmentActionPath accepted a slash in the action")
	}
	if _, err := SegmentActionPath(PathCredentials, "dk_1", ""); err == nil {
		t.Error("SegmentActionPath accepted an empty action")
	}
}

func TestRFC9421SignedGETWithEscapedPathSegment(t *testing.T) {
	k := testKey(t, devicekey.AlgRFC9421)
	path, err := SegmentPath(PathNodes, "nd 1%")
	if err != nil {
		t.Fatalf("SegmentPath: %v", err)
	}
	var mu sync.Mutex
	var seenPath string
	var verifyErr error
	seenNonces := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenPath = r.URL.EscapedPath()
		verifyErr = verifyRFC9421Server(r, body, k, seenNonces)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"node_id":"nd 1%"}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, k, Options{})
	resp, err := c.Get(context.Background(), path, nil, nil)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("server verification failed: %v", verifyErr)
	}
	if seenPath != "/console/v0/nodes/nd%201%25" {
		t.Errorf("escaped path seen by server = %q", seenPath)
	}
}

func TestDisableAndDeleteCredential(t *testing.T) {
	k := testKey(t, devicekey.AlgRFC9421)
	type record struct {
		method string
		path   string
		reauth string
	}
	var mu sync.Mutex
	var records []record
	var verifyErr error
	seenNonces := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		records = append(records, record{method: r.Method, path: r.URL.EscapedPath(), reauth: r.Header.Get(ReauthHeaderName)})
		if err := verifyRFC9421Server(r, body, k, seenNonces); err != nil {
			verifyErr = err
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			_, _ = w.Write([]byte(`{"credential_id":"dk_1","status":"deleted"}`))
			return
		}
		_, _ = w.Write([]byte(`{"credential_id":"dk_1","status":"disabled"}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, k, Options{})
	ctx := context.Background()

	if _, err := c.DisableCredential(ctx, "dk_1", "rt-token-1"); err != nil {
		t.Fatalf("DisableCredential: %v", err)
	}
	if _, err := c.DeleteCredential(ctx, "dk_1", "rt-token-2"); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	// Bad ids and empty tokens are refused before any request is sent.
	if _, err := c.DisableCredential(ctx, "../dk_1", "rt"); err == nil {
		t.Error("DisableCredential accepted a traversal id")
	}
	if _, err := c.DeleteCredential(ctx, "dk_1", "  "); err == nil {
		t.Error("DeleteCredential accepted an empty reauth token")
	}
	if _, err := c.DisableCredential(ctx, "dk_1", ""); err == nil {
		t.Error("DisableCredential accepted an empty reauth token")
	}

	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("server verification failed: %v", verifyErr)
	}
	if len(records) != 2 {
		t.Fatalf("records = %+v, want 2", records)
	}
	if records[0].method != http.MethodPost || records[0].path != "/console/v0/auth/credentials/dk_1/disable" || records[0].reauth != "rt-token-1" {
		t.Errorf("disable request = %+v", records[0])
	}
	if records[1].method != http.MethodDelete || records[1].path != "/console/v0/auth/credentials/dk_1" || records[1].reauth != "rt-token-2" {
		t.Errorf("delete request = %+v", records[1])
	}
}

func TestEndpointKeepsBasePathWithEscapedSegment(t *testing.T) {
	k := testKey(t, devicekey.AlgRFC9421)
	base, err := NormalizeServerBase("https://example.test/base/")
	if err != nil {
		t.Fatalf("NormalizeServerBase: %v", err)
	}
	c, err := New(base, k, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	path, err := SegmentPath(PathNodes, "a b")
	if err != nil {
		t.Fatalf("SegmentPath: %v", err)
	}
	u, err := c.endpoint(path, url.Values{"x": []string{"1 2"}})
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	if got := u.EscapedPath(); got != "/base/console/v0/nodes/a%20b" {
		t.Errorf("EscapedPath = %q", got)
	}
	if got := u.RawQuery; got != "x=1+2" {
		t.Errorf("RawQuery = %q", got)
	}
	if _, err := c.endpoint("/console/v0/nodes/bad\npath", nil); err == nil {
		t.Error("endpoint accepted a control character in the path")
	}
	if _, err := c.endpoint("/console/v0/nodes/%zz", nil); err == nil {
		t.Error("endpoint accepted an invalid percent-encoding")
	}
}

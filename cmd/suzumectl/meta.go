package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

const (
	// pathMeta is the public discovery endpoint served by SuzumeMCP Server
	// (internal/entry/discovery.PathMeta, GET /api/v0/meta).
	pathMeta = "/api/v0/meta"

	// maxServerURLBytes bounds the accepted --server / SUZUMECTL_SERVER value.
	maxServerURLBytes = 2048
)

var (
	// metaTimeout bounds one `suzumectl meta` request (dial, TLS, headers and
	// body). Tests may lower it to exercise the timeout path.
	metaTimeout = 15 * time.Second

	// metaMaxResponseBytes bounds the GET /api/v0/meta response body (1 MiB).
	metaMaxResponseBytes int64 = 1 << 20

	// newMetaHTTPClient builds the HTTP client used by `suzumectl meta`. It is
	// a variable so tests can trust an httptest TLS certificate while keeping
	// the production redirect policy and timeout.
	newMetaHTTPClient = defaultMetaHTTPClient
)

var (
	// errMetaRedirectRefused marks a redirect refused by the URL guard:
	// cross-origin targets, https -> http downgrades, userinfo targets and
	// chains longer than one hop are all rejected (SSRF / downgrade guard).
	errMetaRedirectRefused = stderrors.New("redirect refused")

	// errMetaResponseTooLarge marks a response body above metaMaxResponseBytes.
	errMetaResponseTooLarge = stderrors.New("meta response body exceeds size limit")

	// errMetaInvalidResponse marks a 2xx response that is not the JSON object
	// fixed by docs/suzumemcp-compatibility.md §4 / docs/structured/meta.example.json.
	errMetaInvalidResponse = stderrors.New("invalid meta response")
)

// metaTransportError is a dial, TLS, write or read failure talking to the
// server. It matches ipc.ErrUnavailable so exitCodeOfError maps it to exit 4.
type metaTransportError struct {
	reason string
	err    error
}

func (e *metaTransportError) Error() string {
	if e.err == nil {
		return "cannot reach SuzumeMCP server: " + e.reason
	}
	return "cannot reach SuzumeMCP server: " + e.reason + ": " + e.err.Error()
}

func (e *metaTransportError) Unwrap() error { return e.err }

func (e *metaTransportError) Is(target error) bool { return target == ipc.ErrUnavailable }

// metaServerInfo mirrors discovery.MetaServer in SuzumeMCP/server
// (internal/entry/discovery/meta.go).
type metaServerInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
}

// metaProfileInfo mirrors discovery.MetaProfile.
type metaProfileInfo struct {
	Version   string `json:"version"`
	Status    string `json:"status"`
	Mandatory bool   `json:"mandatory"`
	Endpoint  string `json:"endpoint"`
}

// metaDocument mirrors discovery.Meta, the GET /api/v0/meta response body
// (docs/suzumemcp-compatibility.md §4, docs/structured/meta.example.json).
// Unknown extra fields are ignored (adding fields is compatible); Features and
// Limits use map[string]any so new keys and value types pass through intact.
type metaDocument struct {
	Server     metaServerInfo             `json:"server"`
	APIVersion string                     `json:"api_version"`
	Profiles   map[string]metaProfileInfo `json:"profiles"`
	Features   map[string]any             `json:"features"`
	Limits     map[string]any             `json:"limits"`
	Time       string                     `json:"time"`
}

// runMeta implements `suzumectl meta [--server <url>] [--json]`.
// It fetches GET <server>/api/v0/meta and prints the server version,
// api_version, profiles, features and limits, or the raw JSON with --json.
func (e *commandEnv) runMeta(args []string) error {
	if len(args) > 0 {
		return usagef("meta takes no arguments")
	}
	if err := e.rejectFlags("'meta'", false, false, false, false); err != nil {
		return err
	}
	base, err := normalizeServerBase(e.opts.server)
	if err != nil {
		return err
	}
	endpoint := metaEndpointURL(base)
	timeout := metaTimeout
	client := newMetaHTTPClient(timeout)
	defer client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return usagef("invalid server URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "suzumectl")

	resp, err := client.Do(req)
	if err != nil {
		return classifyMetaError(err, timeout)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, metaMaxResponseBytes+1))
	if err != nil {
		return classifyMetaError(err, timeout)
	}
	if int64(len(body)) > metaMaxResponseBytes {
		return fmt.Errorf("%w: limit is %d bytes", errMetaResponseTooLarge, metaMaxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Shared catalog shape: exitCodeOfError maps 401/403/EPERM to 3 and
		// every other status to 1; writeErrorTo formats it via internal/errfmt.
		return ipc.ParseServerError(resp.StatusCode, body)
	}
	if e.json {
		return writeSanitizedJSON(e.stdout, body)
	}
	doc, err := decodeMetaDocument(body)
	if err != nil {
		return err
	}
	return writeMetaDocument(e.stdout, doc)
}

// normalizeServerBase validates the --server / SUZUMECTL_SERVER base URL.
//
// Rules (fail-closed):
//   - absolute http:// or https:// URL with a host
//   - no embedded credentials (user:pass@)
//   - no query or fragment
//   - plaintext http:// only for loopback hosts (127.0.0.0/8, ::1, localhost)
//
// Error messages never include the raw URL, so credentials embedded in a
// rejected URL cannot leak into the terminal or logs.
func normalizeServerBase(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, usagef("--server <url> or SUZUMECTL_SERVER is required for 'meta'")
	}
	if len(raw) > maxServerURLBytes {
		return nil, usagef("invalid server URL: too long (max %d bytes)", maxServerURLBytes)
	}
	if strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\r\n\t") {
		return nil, usagef("invalid server URL: whitespace is not allowed")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, usagef("invalid server URL: must be an absolute http:// or https:// URL")
	}
	// Credentials are checked first so a URL like https://user:pass@host is
	// always rejected for the right reason and never echoed.
	if u.User != nil {
		return nil, usagef("invalid server URL: embedded credentials (user:pass@) are not allowed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, usagef("invalid server URL: scheme must be https (http is allowed only for loopback)")
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return nil, usagef("invalid server URL: host is required")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, usagef("invalid server URL: query parameters are not allowed")
	}
	if u.Fragment != "" {
		return nil, usagef("invalid server URL: fragments are not allowed")
	}
	if scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, usagef("invalid server URL: plaintext http:// is only allowed for loopback hosts (127.0.0.1, ::1, localhost); use https://")
	}
	u.Scheme = scheme
	return u, nil
}

// isLoopbackHost reports whether host names the local loopback interface:
// "localhost", an IPv4 127.0.0.0/8 literal or an IPv6 ::1 literal.
func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// metaEndpointURL joins the validated base URL with /api/v0/meta, keeping any
// base path prefix (for example https://host/base -> https://host/base/api/v0/meta).
func metaEndpointURL(base *url.URL) string {
	u := *base
	u.Path = strings.TrimRight(u.Path, "/") + pathMeta
	u.RawPath = ""
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String()
}

// defaultMetaHTTPClient builds the production client for `suzumectl meta`:
// no proxy, TLS 1.2 minimum, the meta timeout and the redirect guard.
func defaultMetaHTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		// Direct connection only: environment proxies must not see or reroute
		// an administrator's request to the server (SSRF / downgrade guard).
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          2,
		IdleConnTimeout:       15 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: metaCheckRedirect,
	}
}

// metaCheckRedirect refuses SSRF and downgrade redirects: at most one hop is
// followed and it must stay on the exact same origin (scheme, host and
// effective port). Cross-origin targets, https -> http downgrades and targets
// carrying userinfo are rejected.
func metaCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) > 1 {
		return fmt.Errorf("%w: too many redirects (at most one is allowed)", errMetaRedirectRefused)
	}
	if req.URL == nil {
		return fmt.Errorf("%w: invalid redirect target", errMetaRedirectRefused)
	}
	if req.URL.User != nil {
		return fmt.Errorf("%w: redirect target contains credentials", errMetaRedirectRefused)
	}
	if !sameOrigin(via[0].URL, req.URL) {
		if strings.EqualFold(via[0].URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
			return fmt.Errorf("%w: https to http downgrade", errMetaRedirectRefused)
		}
		return fmt.Errorf("%w: cross-origin redirect", errMetaRedirectRefused)
	}
	return nil
}

// sameOrigin reports whether a and b share scheme, host and effective port.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// classifyMetaError maps a client.Do / body read failure to the suzumectl exit
// code contract: refused redirects stay a general failure, timeouts and
// connection failures match ipc.ErrUnavailable (exit 4).
func classifyMetaError(err error, timeout time.Duration) error {
	if stderrors.Is(err, errMetaRedirectRefused) {
		// Unwrap *url.Error so the message carries the guard's reason (for
		// example "cross-origin redirect") without repeating the URL.
		var ue *url.Error
		if stderrors.As(err, &ue) && ue.Err != nil {
			return ue.Err
		}
		return err
	}
	if isTimeoutError(err) {
		return &metaTransportError{reason: fmt.Sprintf("timeout after %s", timeout)}
	}
	var ue *url.Error
	if stderrors.As(err, &ue) && ue.Err != nil {
		return &metaTransportError{reason: "connection failed", err: ue.Err}
	}
	return &metaTransportError{reason: "connection failed", err: err}
}

func isTimeoutError(err error) bool {
	if stderrors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return stderrors.As(err, &ne) && ne.Timeout()
}

// decodeMetaDocument parses a 2xx GET /api/v0/meta body. A body that is not
// exactly one JSON object with an api_version string is refused so a captive
// portal, login page or wrong endpoint is never shown as server metadata.
func decodeMetaDocument(body []byte) (*metaDocument, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty response body", errMetaInvalidResponse)
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: response body is not a JSON object", errMetaInvalidResponse)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var doc metaDocument
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: %v", errMetaInvalidResponse, err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after JSON", errMetaInvalidResponse)
	}
	if strings.TrimSpace(doc.APIVersion) == "" {
		return nil, fmt.Errorf("%w: missing api_version", errMetaInvalidResponse)
	}
	return &doc, nil
}

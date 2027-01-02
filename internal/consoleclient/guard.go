// Package consoleclient is the signed HTTP client suzumectl uses to talk to
// the SuzumeMCP Console HTTP API without a browser session.
//
// It shares the fail-closed URL guard and hardened HTTP transport used by
// `suzumectl meta`: https:// only (plaintext http:// only for loopback hosts),
// no embedded credentials, no proxy, TLS 1.2 minimum, a strict same-origin
// single-hop redirect guard, a timeout and a bounded response size.
//
// Two per-request device-key authentication schemes are supported, matching
// SuzumeMCP Server's internal/consoleauth package:
//
//   - RFC 9421 HTTP Message Signatures (alg ecdsa-p256-sha256, tag
//     "suzume-console", raw r||s 64-byte signatures, Content-Digest SHA-256
//     for requests with a body)
//   - DPoP proofs (alg ES256, typ dpop+jwt, public P-256 JWK, single-use jti,
//     htm/htu/iat and a two-step 401 CO_AUT208 DPoP-Nonce challenge)
//
// The client never sends Cookie headers or mixes the two schemes in one
// request (the server rejects mixed authentication with 400 SV_REQ102).
package consoleclient

import (
	"crypto/tls"
	stderrors "errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// MaxServerURLBytes bounds the accepted --server / SUZUMECTL_SERVER value.
	MaxServerURLBytes = 2048

	// DefaultTimeout bounds one Console HTTP request (dial, TLS, headers and
	// body).
	DefaultTimeout = 15 * time.Second

	// DefaultMaxResponseBytes bounds a Console HTTP response body (1 MiB).
	DefaultMaxResponseBytes int64 = 1 << 20
)

var (
	// ErrRedirectRefused marks a redirect refused by the URL guard: cross-origin
	// targets, https -> http downgrades, userinfo targets and chains longer than
	// one hop are all rejected (SSRF / downgrade guard).
	ErrRedirectRefused = stderrors.New("redirect refused")

	// ErrResponseTooLarge marks a response body above the configured limit.
	ErrResponseTooLarge = stderrors.New("response body exceeds size limit")
)

// NormalizeServerBase validates a --server / SUZUMECTL_SERVER base URL.
//
// Rules (fail-closed):
//   - absolute http:// or https:// URL with a host
//   - no embedded credentials (user:pass@)
//   - no query or fragment
//   - plaintext http:// only for loopback hosts (127.0.0.0/8, ::1, localhost)
//
// Error messages never include the raw URL, so credentials embedded in a
// rejected URL cannot leak into the terminal or logs.
func NormalizeServerBase(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("--server <url> or SUZUMECTL_SERVER is required")
	}
	if len(raw) > MaxServerURLBytes {
		return nil, fmt.Errorf("invalid server URL: too long (max %d bytes)", MaxServerURLBytes)
	}
	if strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\r\n\t") {
		return nil, fmt.Errorf("invalid server URL: whitespace is not allowed")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL: must be an absolute http:// or https:// URL")
	}
	// Credentials are checked first so a URL like https://user:pass@host is
	// always rejected for the right reason and never echoed.
	if u.User != nil {
		return nil, fmt.Errorf("invalid server URL: embedded credentials (user:pass@) are not allowed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("invalid server URL: scheme must be https (http is allowed only for loopback)")
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid server URL: host is required")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, fmt.Errorf("invalid server URL: query parameters are not allowed")
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("invalid server URL: fragments are not allowed")
	}
	if scheme == "http" && !IsLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("invalid server URL: plaintext http:// is only allowed for loopback hosts (127.0.0.1, ::1, localhost); use https://")
	}
	u.Scheme = scheme
	return u, nil
}

// IsLoopbackHost reports whether host names the local loopback interface:
// "localhost", an IPv4 127.0.0.0/8 literal or an IPv6 ::1 literal.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// EndpointURL joins a validated base URL with an absolute endpoint path,
// keeping any base path prefix (for example https://host/base and
// /console/v0/auth/me become https://host/base/console/v0/auth/me).
func EndpointURL(base *url.URL, path string) string {
	u := *base
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u.Path = strings.TrimRight(base.Path, "/") + path
	u.RawPath = ""
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String()
}

// NewHTTPClient builds the production Console HTTP client: no proxy, TLS 1.2
// minimum, the timeout and the strict redirect guard (shared with meta).
func NewHTTPClient(timeout time.Duration) *http.Client {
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
		CheckRedirect: CheckRedirect,
	}
}

// CheckRedirect refuses SSRF and downgrade redirects: at most one hop is
// followed and it must stay on the exact same origin (scheme, host and
// effective port). Cross-origin targets, https -> http downgrades and targets
// carrying userinfo are rejected.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) > 1 {
		return fmt.Errorf("%w: too many redirects (at most one is allowed)", ErrRedirectRefused)
	}
	if req.URL == nil {
		return fmt.Errorf("%w: invalid redirect target", ErrRedirectRefused)
	}
	if req.URL.User != nil {
		return fmt.Errorf("%w: redirect target contains credentials", ErrRedirectRefused)
	}
	if !SameOrigin(via[0].URL, req.URL) {
		if strings.EqualFold(via[0].URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
			return fmt.Errorf("%w: https to http downgrade", ErrRedirectRefused)
		}
		return fmt.Errorf("%w: cross-origin redirect", ErrRedirectRefused)
	}
	return nil
}

// SameOrigin reports whether a and b share scheme, host and effective port.
func SameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		EffectivePort(a) == EffectivePort(b)
}

// EffectivePort returns the explicit port of u or the default port of its
// scheme.
func EffectivePort(u *url.URL) string {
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

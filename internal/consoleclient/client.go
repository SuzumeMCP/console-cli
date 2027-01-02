package consoleclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SuzumeMCP/console-cli/internal/devicekey"
	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

// Console API paths (SuzumeMCP/server internal/entry/console/console.go).
const (
	PathReauth      = "/console/v0/auth/reauth"
	PathMe          = "/console/v0/auth/me"
	PathCredentials = "/console/v0/auth/credentials"
	PathDeviceKeys  = "/console/v0/auth/device-keys"
)

const (
	// ReauthHeaderName carries the short-lived reauth token.
	ReauthHeaderName = "X-Suzume-Reauth"
	// ScopeKeysManage is the single-use reauth scope for device-key
	// registration (target_id "new").
	ScopeKeysManage = "keys.manage"
	// ReauthTargetNew is the fixed target_id of keys.manage registrations.
	ReauthTargetNew = "new"
	// RFC9421TagConsole is the RFC 9421 signature tag for the Console profile.
	RFC9421TagConsole = "suzume-console"
	// UserAgent sent by suzumectl.
	UserAgent = "suzumectl"
)

// Options configures a Client. Zero values use the hardened production
// defaults (no proxy, TLS 1.2+, 15s timeout, 1 MiB response limit, system
// clock and crypto/rand).
type Options struct {
	// HTTPClient overrides the HTTP client (tests). When nil,
	// NewHTTPClient(timeout) is used.
	HTTPClient *http.Client
	// Timeout bounds one request when the caller's context has no deadline.
	Timeout time.Duration
	// MaxResponseBytes bounds the response body.
	MaxResponseBytes int64
	// Now supplies the clock (tests).
	Now func() time.Time
	// Rand supplies randomness for nonces and ECDSA signing (tests).
	Rand io.Reader
	// AccessToken, when non-empty, is sent as "Authorization: DPoP <token>".
	// An RFC 9421 request then covers the authorization component; a DPoP
	// proof binds to the token through the ath claim.
	AccessToken string
}

// Client sends per-request device-key signed Console HTTP requests.
type Client struct {
	base        *url.URL
	key         *devicekey.Key
	hc          *http.Client
	timeout     time.Duration
	maxBytes    int64
	now         func() time.Time
	rand        io.Reader
	accessToken string
}

// New builds a Client for base signed with key. The key must be a loaded
// ECDSA P-256 device key (AlgRFC9421 or AlgDPoP).
func New(base *url.URL, key *devicekey.Key, opts Options) (*Client, error) {
	if base == nil || base.Scheme == "" || base.Host == "" {
		return nil, stderrors.New("invalid server URL")
	}
	if key == nil {
		return nil, stderrors.New("device key is required")
	}
	if key.Meta.Alg != devicekey.AlgRFC9421 && key.Meta.Alg != devicekey.AlgDPoP {
		return nil, stderrors.New("device key alg must be ecdsa-p256-sha256 or ES256")
	}
	priv := key.ECDSAPrivateKey()
	if priv == nil || priv.Curve != elliptic.P256() || priv.X == nil || priv.Y == nil {
		return nil, stderrors.New("device key is not a loaded ECDSA P-256 private key")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxBytes := opts.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = NewHTTPClient(timeout)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rnd := opts.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	return &Client{
		base:        base,
		key:         key,
		hc:          hc,
		timeout:     timeout,
		maxBytes:    maxBytes,
		now:         nowFn,
		rand:        rnd,
		accessToken: opts.AccessToken,
	}, nil
}

// Close releases idle HTTP connections held by the client.
func (c *Client) Close() {
	if c != nil && c.hc != nil {
		c.hc.CloseIdleConnections()
	}
}

// Response is one completed Console HTTP response.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// TransportError is a dial, TLS, write or read failure talking to the server.
// It matches ipc.ErrUnavailable so suzumectl maps it to exit code 4.
type TransportError struct {
	Reason string
	Err    error
}

func (e *TransportError) Error() string {
	if e.Err == nil {
		return "cannot reach SuzumeMCP server: " + e.Reason
	}
	return "cannot reach SuzumeMCP server: " + e.Reason + ": " + e.Err.Error()
}

func (e *TransportError) Unwrap() error { return e.Err }

func (e *TransportError) Is(target error) bool { return target == ipc.ErrUnavailable }

// Get sends a signed GET request to path with optional query parameters and
// extra headers.
func (c *Client) Get(ctx context.Context, path string, query url.Values, extra http.Header) (*Response, error) {
	return c.DoJSON(ctx, http.MethodGet, path, query, nil, extra)
}

// PostJSON marshals payload as JSON and sends a signed POST request to path.
func (c *Client) PostJSON(ctx context.Context, path string, query url.Values, payload any, extra http.Header) (*Response, error) {
	if payload == nil {
		return c.DoJSON(ctx, http.MethodPost, path, query, nil, extra)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode request body: %w", err)
	}
	return c.DoJSON(ctx, http.MethodPost, path, query, body, extra)
}

// DoJSON sends one signed Console request. For a DPoP key, a 401 CO_AUT208
// response carrying a DPoP-Nonce header is retried exactly once with a fresh
// jti and the returned nonce. A non-2xx response returns both the Response and
// an *ipc.ServerError.
func (c *Client) DoJSON(ctx context.Context, method, path string, query url.Values, body []byte, extra http.Header) (*Response, error) {
	if c == nil || c.key == nil {
		return nil, stderrors.New("console client is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	if method == "" {
		method = http.MethodGet
	}
	u, err := c.endpoint(path, query)
	if err != nil {
		return nil, err
	}
	if len(extra) > 0 {
		extra = extra.Clone()
	} else {
		extra = http.Header{}
	}
	// Never allow a caller to inject a Cookie or a second signing header: the
	// server rejects mixed authentication with 400 SV_REQ102.
	for _, h := range []string{"Cookie", "DPoP", "Signature-Input", "Signature", "Content-Digest"} {
		extra.Del(h)
	}
	if c.accessToken != "" {
		extra.Set("Authorization", "DPoP "+c.accessToken)
	}

	if c.key.Meta.Alg == devicekey.AlgDPoP {
		resp, err := c.attempt(ctx, method, u, body, extra, "")
		if err == nil {
			return resp, nil
		}
		var se *ipc.ServerError
		if resp != nil && resp.StatusCode == http.StatusUnauthorized && stderrors.As(err, &se) &&
			strings.EqualFold(se.Code, "CO_AUT208") {
			if nonce := strings.TrimSpace(resp.Header.Get("DPoP-Nonce")); nonce != "" {
				return c.attempt(ctx, method, u, body, extra, nonce)
			}
		}
		return resp, err
	}
	return c.attempt(ctx, method, u, body, extra, "")
}

func (c *Client) endpoint(path string, query url.Values) (*url.URL, error) {
	if path == "" || !strings.HasPrefix(path, "/") {
		return nil, stderrors.New("console path must start with '/'")
	}
	if strings.ContainsAny(path, "\r\n\x00") {
		return nil, stderrors.New("console path contains forbidden control characters")
	}
	// path carries already escaped resource segments (url.PathEscape in
	// SegmentPath). Rebuilding RawPath from the escaped form keeps a %2F or
	// %25 segment intact on the wire and in the RFC 9421 @path component
	// instead of double-escaping it.
	escaped := strings.TrimRight(c.base.EscapedPath(), "/") + path
	decoded, uerr := url.PathUnescape(escaped)
	if uerr != nil {
		return nil, stderrors.New("console path contains invalid percent-encoding")
	}
	u := *c.base
	u.Path = decoded
	if escaped != decoded {
		u.RawPath = escaped
	} else {
		u.RawPath = ""
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return &u, nil
}

// attempt builds, signs and sends one HTTP request. dpopNonce is only used for
// DPoP keys on the retry after a CO_AUT208 challenge.
func (c *Client) attempt(ctx context.Context, method string, u *url.URL, body []byte, extra http.Header, dpopNonce string) (*Response, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return nil, stderrors.New("invalid console request URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vals := range extra {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	switch c.key.Meta.Alg {
	case devicekey.AlgRFC9421:
		if err := c.signRFC9421(req, body); err != nil {
			return nil, err
		}
	case devicekey.AlgDPoP:
		if err := c.signDPoP(req, dpopNonce); err != nil {
			return nil, err
		}
	default:
		return nil, stderrors.New("unsupported device key alg")
	}

	httpResp, err := c.hc.Do(req)
	if err != nil {
		return nil, c.classifyTransportError(err)
	}
	defer httpResp.Body.Close()
	data, rerr := io.ReadAll(io.LimitReader(httpResp.Body, c.maxBytes+1))
	if rerr != nil {
		return nil, c.classifyTransportError(rerr)
	}
	if int64(len(data)) > c.maxBytes {
		return nil, fmt.Errorf("%w: limit is %d bytes", ErrResponseTooLarge, c.maxBytes)
	}
	resp := &Response{StatusCode: httpResp.StatusCode, Header: httpResp.Header, Body: data}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return resp, ipc.ParseServerError(httpResp.StatusCode, data)
	}
	return resp, nil
}

func (c *Client) classifyTransportError(err error) error {
	if stderrors.Is(err, ErrRedirectRefused) {
		var ue *url.Error
		if stderrors.As(err, &ue) && ue.Err != nil {
			return ue.Err
		}
		return err
	}
	var ne net.Error
	if stderrors.Is(err, context.DeadlineExceeded) || (stderrors.As(err, &ne) && ne.Timeout()) {
		return &TransportError{Reason: fmt.Sprintf("timeout after %s", c.timeout)}
	}
	var ue *url.Error
	if stderrors.As(err, &ue) && ue.Err != nil {
		return &TransportError{Reason: "connection failed", Err: ue.Err}
	}
	return &TransportError{Reason: "connection failed", Err: err}
}

// signRFC9421 attaches Content-Digest (for a body), Signature-Input and
// Signature to req. It matches the server's verifyDeviceKeyRFC9421 byte for
// byte: component order @method @authority @path [@query] [content-digest]
// [authorization], params created/alg/keyid/nonce/tag, raw r||s 64-byte
// ECDSA signature (never DER).
func (c *Client) signRFC9421(req *http.Request, body []byte) error {
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		req.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	}
	comps := []string{"@method", "@authority", "@path"}
	u := req.URL
	if u.RawQuery != "" {
		comps = append(comps, "@query")
	}
	if len(body) > 0 {
		comps = append(comps, "content-digest")
	}
	if strings.TrimSpace(req.Header.Get("Authorization")) != "" {
		comps = append(comps, "authorization")
	}
	compValue := func(name string) (string, error) {
		switch name {
		case "@method":
			return req.Method, nil
		case "@authority":
			if u.Host == "" {
				return "", stderrors.New("request has no authority")
			}
			return u.Host, nil
		case "@path":
			p := u.EscapedPath()
			if p == "" {
				p = "/"
			}
			return p, nil
		case "@query":
			if u.RawQuery == "" {
				return "", stderrors.New("request has no query")
			}
			return "?" + u.RawQuery, nil
		case "content-digest":
			v := req.Header.Get("Content-Digest")
			if v == "" {
				return "", stderrors.New("missing Content-Digest")
			}
			return v, nil
		case "authorization":
			v := req.Header.Get("Authorization")
			if v == "" {
				return "", stderrors.New("missing Authorization")
			}
			return v, nil
		default:
			return "", stderrors.New("unsupported covered component")
		}
	}
	nonceBytes, err := c.randomBytes(16)
	if err != nil {
		return fmt.Errorf("generate signature nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	created := c.now().Unix()

	var compsText strings.Builder
	compsText.WriteByte('(')
	for i, name := range comps {
		if i > 0 {
			compsText.WriteByte(' ')
		}
		compsText.WriteString(`"` + name + `"`)
	}
	compsText.WriteByte(')')
	paramsText := fmt.Sprintf(`;created=%d;alg="%s";keyid="%s";nonce="%s";tag="%s"`,
		created, devicekey.AlgRFC9421, c.key.Meta.KeyID, nonce, RFC9421TagConsole)

	var base strings.Builder
	for _, name := range comps {
		val, verr := compValue(name)
		if verr != nil {
			return verr
		}
		base.WriteString(`"` + name + `": ` + val + "\n")
	}
	base.WriteString(`"@signature-params": ` + compsText.String() + paramsText)
	// RFC 9421 mandates SHA-256 over the signature base (a protocol transcript
	// hash, not credential storage); the Authorization header value is covered
	// because the server requires it when present.
	sum := sha256.Sum256([]byte(base.String()))
	rawSig, err := c.signP256(sum[:])
	if err != nil {
		return err
	}
	req.Header.Set("Signature-Input", "sig1="+compsText.String()+paramsText)
	req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(rawSig)+":")
	return nil
}

func (c *Client) randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.rand, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// signP256 signs digest with ECDSA P-256 and returns the raw r||s 64-byte
// signature (two zero-padded 32-byte big-endian integers).
func (c *Client) signP256(digest []byte) ([]byte, error) {
	priv := c.key.ECDSAPrivateKey()
	if priv == nil {
		return nil, stderrors.New("device key has no private key")
	}
	r, s, err := ecdsa.Sign(c.rand, priv, digest)
	if err != nil {
		return nil, fmt.Errorf("sign request: %w", err)
	}
	return encodeRawECDSASignature(r, s)
}

func encodeRawECDSASignature(r, s *big.Int) ([]byte, error) {
	if r == nil || s == nil || r.Sign() <= 0 || s.Sign() <= 0 {
		return nil, stderrors.New("invalid ECDSA signature")
	}
	rb, sb := r.Bytes(), s.Bytes()
	if len(rb) > 32 || len(sb) > 32 {
		return nil, stderrors.New("ECDSA signature does not fit P-256")
	}
	sig := make([]byte, 64)
	copy(sig[32-len(rb):32], rb)
	copy(sig[64-len(sb):64], sb)
	return sig, nil
}

// DecodeJSON decodes exactly one JSON value from body into dst.
func DecodeJSON(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(body)))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode server response: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return stderrors.New("server response contains trailing data after JSON")
	}
	return nil
}

// DecodeJSONObject decodes exactly one JSON object into a map[string]any with
// json.Number values so integers stay exact.
func DecodeJSONObject(body []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(body)))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("decode server response: %w", err)
	}
	if obj == nil {
		return nil, stderrors.New("server response is not a JSON object")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, stderrors.New("server response contains trailing data after JSON")
	}
	return obj, nil
}

// MFAProof is the fresh MFA verification of POST /console/v0/auth/reauth.
type MFAProof struct {
	Method string `json:"method"`
	Code   string `json:"code,omitempty"`
}

// ReauthRequest is the POST /console/v0/auth/reauth body.
type ReauthRequest struct {
	ActionScope string   `json:"action_scope"`
	TargetID    string   `json:"target_id,omitempty"`
	MFAProof    MFAProof `json:"mfa_proof"`
}

type reauthResponse struct {
	ReauthToken string `json:"reauth_token"`
	ActionScope string `json:"action_scope"`
	TargetID    string `json:"target_id,omitempty"`
	Mode        string `json:"mode"`
	ExpiresAt   int64  `json:"expires_at"`
	TTLSec      int64  `json:"ttl_sec"`
}

// Reauth calls POST /console/v0/auth/reauth with a TOTP MFA proof, signed
// with this client's device key (the server binds the issued token to
// (principal_id, key_id)). The caller must never print the returned token.
func (c *Client) Reauth(ctx context.Context, scope, targetID, totpCode string) (string, error) {
	req := ReauthRequest{
		ActionScope: scope,
		TargetID:    targetID,
		MFAProof:    MFAProof{Method: "totp", Code: totpCode},
	}
	resp, err := c.PostJSON(ctx, PathReauth, nil, req, nil)
	if err != nil {
		return "", err
	}
	var res reauthResponse
	if err := DecodeJSON(resp.Body, &res); err != nil {
		return "", err
	}
	if strings.TrimSpace(res.ReauthToken) == "" {
		return "", stderrors.New("reauth response did not include a token")
	}
	return res.ReauthToken, nil
}

// CredentialView is the secret-free summary of one Console credential
// (consoleauth.CredentialView).
type CredentialView struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Name       string `json:"name,omitempty"`
	Label      string `json:"label,omitempty"`
	Alg        string `json:"alg,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	JKT        string `json:"jkt,omitempty"`
	Status     string `json:"status"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt *int64 `json:"last_used_at,omitempty"`
}

// CredentialList is the GET /console/v0/auth/credentials response.
type CredentialList struct {
	WebAuthn   []CredentialView `json:"webauthn"`
	TOTP       []CredentialView `json:"totp"`
	DeviceKeys []CredentialView `json:"device_keys"`
}

// PrincipalView mirrors consoleauth.PrincipalView.
type PrincipalView struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	DisplayName    string `json:"display_name,omitempty"`
	Kind           string `json:"kind"`
	IsConsoleAdmin bool   `json:"is_console_admin"`
}

// SessionView mirrors consoleauth.SessionView.
type SessionView struct {
	ID            string `json:"id"`
	AuthMethod    string `json:"auth_method"`
	CreatedAt     int64  `json:"created_at"`
	LastSeenAt    int64  `json:"last_seen_at"`
	IdleExpiresAt int64  `json:"idle_expires_at"`
	MaxExpiresAt  int64  `json:"max_expires_at"`
}

// MeResult is the GET /console/v0/auth/me response.
type MeResult struct {
	Principal   PrincipalView   `json:"principal"`
	Session     SessionView     `json:"session"`
	Credentials *CredentialList `json:"credentials"`
	Methods     []string        `json:"methods"`
	Preferred   string          `json:"preferred"`
}

// DeviceKeyRegisterRequest is the POST /console/v0/auth/device-keys body.
type DeviceKeyRegisterRequest struct {
	Label     string `json:"label,omitempty"`
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
}

// RegisterDeviceKey registers a P-256 public key with the server using a
// single-use keys.manage reauth token bound to target_id "new". publicKeyB64
// is the base64 standard (padded) SPKI DER of the key.
func (c *Client) RegisterDeviceKey(ctx context.Context, label, alg, publicKeyB64, reauthToken string) (*CredentialView, error) {
	if strings.TrimSpace(reauthToken) == "" {
		return nil, stderrors.New("reauth token is required")
	}
	extra := http.Header{}
	extra.Set(ReauthHeaderName, reauthToken)
	req := DeviceKeyRegisterRequest{Label: label, Alg: alg, PublicKey: publicKeyB64}
	resp, err := c.PostJSON(ctx, PathDeviceKeys, nil, req, extra)
	if err != nil {
		return nil, err
	}
	var view CredentialView
	if err := DecodeJSON(resp.Body, &view); err != nil {
		return nil, err
	}
	return &view, nil
}

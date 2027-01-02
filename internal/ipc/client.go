// Package ipc is the suzumectl client for the local SuzumeMCP Console Unix
// domain socket (HTTP/1.1 with JSON over /run/suzumemcp/console.sock).
//
// Only the local Unix socket transport is supported. On platforms without
// local Unix sockets (Windows) the client is fail-closed: NewClient returns an
// error wrapping ErrUnsupportedPlatform and no transport is ever opened.
//
// The server-side contract is SuzumeMCP/server internal/consoleipc: requests
// and responses are JSON (Content-Type: application/json), errors use the
// shared SuzumeMCP catalog shape ({code, name, http_status, retryable,
// detail?}) and a peer denied by SO_PEERCRED answers 403
// {"error":"EPERM","code":"EPERM",...}. This client keeps the server's error
// payload verbatim in ServerError.Raw and also decodes the {"error":{"code",
// "message"}} envelope form into the same fields.
package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultSocketPath is the default local Console socket path.
	DefaultSocketPath = "/run/suzumemcp/console.sock"

	// MaxSocketPathBytes is the longest Unix socket path accepted, matching
	// sockaddr_un.sun_path (108 bytes including the trailing NUL).
	MaxSocketPathBytes = 107

	// DefaultTimeout bounds a single request: dial, write, response headers
	// and body read.
	DefaultTimeout = 15 * time.Second

	// DefaultMaxResponseBytes is the default upper bound of a response body.
	DefaultMaxResponseBytes int64 = 1 << 20
)

var (
	// ErrUnsupportedPlatform is returned on platforms without local Unix
	// socket support (Windows). The client never falls back to TCP.
	ErrUnsupportedPlatform = stderrors.New("ipc: local Unix socket is not supported on this platform")

	// ErrUnavailable marks dial or transport failures, including a missing
	// socket and a request timeout.
	ErrUnavailable = stderrors.New("ipc: console socket unavailable")

	// ErrAuth marks an authentication or permission rejection by the server
	// (HTTP 401/403 or the EPERM peer check).
	ErrAuth = stderrors.New("ipc: permission denied")

	// ErrResponseTooLarge is returned when the response body exceeds the
	// configured size limit.
	ErrResponseTooLarge = stderrors.New("ipc: response body exceeds size limit")

	// ErrInvalidSocketPath is returned when a socket path is empty, relative,
	// unclean, over-long or contains forbidden characters.
	ErrInvalidSocketPath = stderrors.New("ipc: invalid socket path")

	// ErrInvalidRequestPath is returned when a request path is not an absolute
	// origin-form path safe to send over the socket.
	ErrInvalidRequestPath = stderrors.New("ipc: invalid request path")
)

// Options configures a Client. The zero value of each field selects the
// documented default, except SocketPath which is required.
type Options struct {
	// SocketPath is the absolute path of the Console Unix socket.
	SocketPath string
	// Timeout bounds one request (default DefaultTimeout).
	Timeout time.Duration
	// MaxResponseBytes bounds the response body (default
	// DefaultMaxResponseBytes).
	MaxResponseBytes int64
}

// Client talks HTTP/1.1 over the local Console Unix domain socket.
type Client struct {
	socketPath       string
	timeout          time.Duration
	maxResponseBytes int64
	hc               *http.Client
}

// NewClient returns a client for the socket at socketPath with the default
// timeout and response size limit.
func NewClient(socketPath string) (*Client, error) {
	return NewClientWithOptions(Options{SocketPath: socketPath})
}

// NewClientWithOptions validates opts and returns a client. It fails closed on
// platforms without local Unix sockets (wrapping ErrUnsupportedPlatform).
func NewClientWithOptions(opts Options) (*Client, error) {
	if err := platformSupported(); err != nil {
		return nil, err
	}
	if err := ValidateSocketPath(opts.SocketPath); err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxResponse := opts.MaxResponseBytes
	if maxResponse <= 0 {
		maxResponse = DefaultMaxResponseBytes
	}
	c := &Client{
		socketPath:       opts.SocketPath,
		timeout:          timeout,
		maxResponseBytes: maxResponse,
	}
	hc, err := newHTTPClient(c)
	if err != nil {
		return nil, err
	}
	c.hc = hc
	return c, nil
}

// SocketPath returns the socket path the client connects to.
func (c *Client) SocketPath() string { return c.socketPath }

// Timeout returns the per-request timeout.
func (c *Client) Timeout() time.Duration { return c.timeout }

// MaxResponseBytes returns the response body size limit.
func (c *Client) MaxResponseBytes() int64 { return c.maxResponseBytes }

// Close releases idle connections held by the client.
func (c *Client) Close() error {
	if c != nil && c.hc != nil {
		c.hc.CloseIdleConnections()
	}
	return nil
}

// ValidateSocketPath rejects empty, relative, unclean, over-long or
// traversal socket paths. The socket path comes from configuration or
// --socket; it must be a normal absolute path to a file (same rules as the
// server-side consoleipc validation).
func ValidateSocketPath(path string) error {
	if path == "" {
		return fmt.Errorf("%w: socket path must not be empty", ErrInvalidSocketPath)
	}
	if strings.ContainsRune(path, 0) || strings.ContainsAny(path, "\r\n") {
		return fmt.Errorf("%w: socket path must not contain control characters", ErrInvalidSocketPath)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: socket path must be an absolute path", ErrInvalidSocketPath)
	}
	if len(path) > MaxSocketPathBytes {
		return fmt.Errorf("%w: socket path is longer than %d bytes", ErrInvalidSocketPath, MaxSocketPathBytes)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("%w: socket path must be clean (no '.', '..' or duplicate separators)", ErrInvalidSocketPath)
	}
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == "." || part == ".." {
			return fmt.Errorf("%w: socket path must not contain path traversal segments", ErrInvalidSocketPath)
		}
	}
	dir, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." || dir == "" {
		return fmt.Errorf("%w: socket path must name a file", ErrInvalidSocketPath)
	}
	if strings.ContainsAny(path, " \t") {
		return fmt.Errorf("%w: socket path must not contain whitespace", ErrInvalidSocketPath)
	}
	return nil
}

// validateRequestPath checks that p is an absolute origin-form path (no
// scheme, host, fragment or control characters) and returns the URL to send
// over the Unix socket (host "unix" is only a placeholder and never dialed).
func validateRequestPath(p string) (*url.URL, error) {
	if p == "" || !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("%w: must start with '/'", ErrInvalidRequestPath)
	}
	if strings.HasPrefix(p, "//") {
		return nil, fmt.Errorf("%w: must not start with '//'", ErrInvalidRequestPath)
	}
	if strings.ContainsAny(p, "\r\n\x00 \t") {
		return nil, fmt.Errorf("%w: contains forbidden characters", ErrInvalidRequestPath)
	}
	u, err := url.Parse("http://unix" + p)
	if err != nil || u.Scheme != "http" || u.Host != "unix" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: malformed path", ErrInvalidRequestPath)
	}
	return u, nil
}

// Response is a complete response read from the console socket. Body is
// always read in full (bounded by MaxResponseBytes) so callers can inspect
// error payloads verbatim.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// OK reports whether the response has a 2xx status.
func (r *Response) OK() bool {
	return r != nil && r.StatusCode >= 200 && r.StatusCode < 300
}

// DecodeJSON decodes Body into v as exactly one JSON value and rejects
// trailing data.
func (r *Response) DecodeJSON(v any) error {
	if r == nil {
		return stderrors.New("ipc: nil response")
	}
	trimmed := bytes.TrimSpace(r.Body)
	if len(trimmed) == 0 {
		return stderrors.New("ipc: response body is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("ipc: decode response JSON: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return stderrors.New("ipc: unexpected trailing data after JSON response")
	}
	return nil
}

// ServerError is a non-2xx response from the console socket. Raw preserves
// the server's response body byte for byte, so no field (code, name,
// http_status, retryable, detail, location, ...) is lost even when this
// version does not know it.
//
// Two shapes are decoded into the common fields:
//
//	{"code":"SV_REQ101","name":"REQUEST_INVALID","http_status":400,"retryable":false,"detail":"..."}
//	{"error":{"code":"CO_AUT201","message":"..."}}
//
// and the SO_PEERCRED denial shape {"error":"EPERM","code":"EPERM",
// "http_status":403,"detail":"..."}.
type ServerError struct {
	// StatusCode is the HTTP status line status of the response.
	StatusCode int
	// Code is the machine-readable error code (for example SV_REQ101 or
	// EPERM), when the server sent one.
	Code string
	// Name is the catalog error name (for example REQUEST_INVALID).
	Name string
	// Message is the human-readable message: the envelope "message", the
	// catalog "detail", the catalog "name" or the "code", in that order.
	Message string
	// Detail is the catalog "detail" field, when present.
	Detail string
	// HTTPStatus is the error object's "http_status" field, when present.
	HTTPStatus int
	// Retryable is the catalog "retryable" field, when present.
	Retryable *bool
	// Raw is the complete response body exactly as received.
	Raw json.RawMessage
}

// Error implements the error interface.
func (e *ServerError) Error() string {
	if e == nil {
		return "<nil>"
	}
	status := e.StatusCode
	if status == 0 {
		status = e.HTTPStatus
	}
	switch {
	case e.Code != "" && e.Message != "" && e.Message != e.Code:
		return fmt.Sprintf("suzumemcp server error %s: %s (HTTP %d)", e.Code, e.Message, status)
	case e.Code != "":
		return fmt.Sprintf("suzumemcp server error %s (HTTP %d)", e.Code, status)
	case e.Message != "":
		return fmt.Sprintf("suzumemcp server error: %s (HTTP %d)", e.Message, status)
	default:
		return fmt.Sprintf("suzumemcp server error (HTTP %d)", status)
	}
}

// Is reports whether the rejection is an authentication or permission
// failure (errors.Is(err, ErrAuth)).
func (e *ServerError) Is(target error) bool {
	if target != ErrAuth || e == nil {
		return false
	}
	if e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden {
		return true
	}
	if e.HTTPStatus == http.StatusUnauthorized || e.HTTPStatus == http.StatusForbidden {
		return true
	}
	return strings.EqualFold(e.Code, "EPERM")
}

// ParseServerError decodes a non-2xx SuzumeMCP error response body into a
// ServerError while keeping the exact bytes in Raw. It is shared by the
// console socket client and by HTTP callers such as `suzumectl meta`, whose
// GET /api/v0/meta errors use the same catalog shape. Non-JSON bodies (for
// example a plain-text proxy error) still produce a ServerError with
// StatusCode and Raw set.
func ParseServerError(status int, body []byte) *ServerError {
	return parseServerError(status, body)
}

// parseServerError decodes a non-2xx body while keeping the exact bytes in
// Raw. Non-JSON bodies (for example a plain-text proxy error) still produce a
// ServerError with StatusCode and Raw set.
func parseServerError(status int, body []byte) *ServerError {
	e := &ServerError{StatusCode: status}
	if len(body) > 0 {
		e.Raw = append(json.RawMessage(nil), body...)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return e
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil || top == nil {
		return e
	}
	applyErrorFields(top, e)
	if raw, ok := top["error"]; ok {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(raw, &nested); err == nil && nested != nil {
			applyErrorFields(nested, e)
		} else {
			var s string
			if err := json.Unmarshal(raw, &s); err == nil && s != "" {
				if e.Code == "" {
					e.Code = s
				}
				if e.Message == "" {
					e.Message = s
				}
			}
		}
	}
	if e.Message == "" {
		switch {
		case e.Detail != "":
			e.Message = e.Detail
		case e.Name != "":
			e.Message = e.Name
		default:
			e.Message = e.Code
		}
	}
	return e
}

func applyErrorFields(m map[string]json.RawMessage, e *ServerError) {
	if v := rawString(m["code"]); v != "" {
		e.Code = v
	}
	if v := rawString(m["name"]); v != "" {
		e.Name = v
	}
	if v := rawString(m["message"]); v != "" {
		e.Message = v
	}
	if v := rawString(m["detail"]); v != "" {
		e.Detail = v
	}
	var status int
	if raw, ok := m["http_status"]; ok && json.Unmarshal(raw, &status) == nil && status != 0 {
		e.HTTPStatus = status
	}
	var retryable bool
	if raw, ok := m["retryable"]; ok && json.Unmarshal(raw, &retryable) == nil {
		b := retryable
		e.Retryable = &b
	}
}

func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

// TransportError wraps a dial, write or read failure on the Unix socket. It
// matches ErrUnavailable and exposes the underlying error through Unwrap
// (for example os.ErrNotExist when the socket file is missing).
type TransportError struct {
	// Path is the socket path that failed.
	Path string
	// Op is "dial" when the connection could not be established, otherwise
	// "request".
	Op string
	// Err is the underlying error.
	Err error
}

// Error implements the error interface.
func (e *TransportError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Op == "dial" {
		return fmt.Sprintf("ipc: cannot connect to console socket %s: %v", e.Path, e.Err)
	}
	return fmt.Sprintf("ipc: request to console socket %s failed: %v", e.Path, e.Err)
}

// Unwrap returns the underlying error.
func (e *TransportError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is reports whether the failure means the console socket is unavailable
// (errors.Is(err, ErrUnavailable)).
func (e *TransportError) Is(target error) bool {
	return target == ErrUnavailable
}

// Do sends one HTTP/1.1 request over the console socket and reads the whole
// response (bounded by MaxResponseBytes).
//
// A transport failure returns nil and an error wrapping ErrUnavailable; a
// canceled context returns ctx.Err() (wrapping context.Canceled); an
// over-sized response returns an error wrapping ErrResponseTooLarge. A non-2xx
// response returns both the Response and a *ServerError describing it.
func (c *Client) Do(ctx context.Context, method, path string, body []byte) (*Response, error) {
	if c == nil || c.hc == nil {
		return nil, ErrUnsupportedPlatform
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if method == "" {
		method = http.MethodGet
	}
	u, err := validateRequestPath(path)
	if err != nil {
		return nil, err
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return nil, fmt.Errorf("ipc: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "suzumectl")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	httpResp, err := c.hc.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, &TransportError{Path: c.socketPath, Op: transportOp(err), Err: err}
	}
	defer httpResp.Body.Close()

	limit := c.maxResponseBytes
	data, err := io.ReadAll(io.LimitReader(httpResp.Body, limit+1))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, &TransportError{Path: c.socketPath, Op: "request", Err: err}
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: limit is %d bytes", ErrResponseTooLarge, limit)
	}
	resp := &Response{
		StatusCode: httpResp.StatusCode,
		Header:     httpResp.Header.Clone(),
		Body:       data,
	}
	if !resp.OK() {
		return resp, parseServerError(resp.StatusCode, data)
	}
	return resp, nil
}

// transportOp classifies a http.Client error as a dial failure when it wraps
// a net.OpError with Op "dial".
func transportOp(err error) string {
	var opErr *net.OpError
	if stderrors.As(err, &opErr) && opErr.Op == "dial" {
		return "dial"
	}
	return "request"
}

// Get sends GET path over the console socket.
func (c *Client) Get(ctx context.Context, path string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, path, nil)
}

// Post sends POST path with payload encoded as JSON.
//
// A nil payload sends no body. A json.RawMessage or []byte payload is sent
// as-is after checking it holds valid JSON. Any other value is marshaled with
// encoding/json.
func (c *Client) Post(ctx context.Context, path string, payload any) (*Response, error) {
	body, err := encodePayload(payload)
	if err != nil {
		return nil, err
	}
	return c.Do(ctx, http.MethodPost, path, body)
}

func encodePayload(payload any) ([]byte, error) {
	switch v := payload.(type) {
	case nil:
		return nil, nil
	case json.RawMessage:
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) == 0 {
			return nil, nil
		}
		if !json.Valid(trimmed) {
			return nil, stderrors.New("ipc: raw JSON payload is not valid JSON")
		}
		return append([]byte(nil), trimmed...), nil
	case []byte:
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) == 0 {
			return nil, nil
		}
		if !json.Valid(trimmed) {
			return nil, stderrors.New("ipc: raw JSON payload is not valid JSON")
		}
		return append([]byte(nil), trimmed...), nil
	default:
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("ipc: encode request JSON: %w", err)
		}
		return data, nil
	}
}

// IsSocketMissing reports whether err is a dial/stat failure caused by the
// socket file not existing.
func IsSocketMissing(err error) bool {
	return stderrors.Is(err, ErrUnavailable) && stderrors.Is(err, os.ErrNotExist)
}

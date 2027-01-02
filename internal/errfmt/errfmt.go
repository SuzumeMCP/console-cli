// Package errfmt formats SuzumeMCP error responses for suzumectl.
//
// It maps the catalog error codes (CO_*, SV_*, NP_*, EPERM) to a short
// description and a next-step hint, keeps the server-provided fields
// (code, http_status, retryable, detail) intact for unknown codes, escapes
// control characters so terminal output can never be driven by server data,
// and renders the machine-readable envelope
//
//	{"error":{"code":...,"http_status":...,"retryable":...,"detail":...,"hint":...}}
//
// used by --json mode.
package errfmt

import (
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

// maxDetailRunes bounds how much of a non-JSON error body is kept as Detail
// (for example a plain-text 502 page from a reverse proxy).
const maxDetailRunes = 200

// Info is the unified, render-ready form of a server error.
type Info struct {
	// Code is the server error code (for example CO_AUT205 or EPERM). It is
	// empty when the response carried no JSON error code.
	Code string
	// Name is the catalog error name: the server-provided name, or the
	// built-in catalog name when the server omitted it.
	Name string
	// HTTPStatus is the HTTP status of the response (0 for client-side errors).
	HTTPStatus int
	// Retryable is the server's retryable flag (false when unknown).
	Retryable bool
	// Detail is the server-provided detail (raw text; escaped on render).
	Detail string
	// Description is the short catalog description of Code (empty when the
	// code is unknown).
	Description string
	// Hint is the next-step hint for Code.
	Hint string
}

// FromError extracts a SuzumeMCP server error from err. It reports false for
// client-side errors (usage, transport failures and the like).
func FromError(err error) (Info, bool) {
	var se *ipc.ServerError
	if stderrors.As(err, &se) && se != nil {
		return FromServerError(se), true
	}
	return Info{}, false
}

// FromServerError builds Info from a decoded server error response. Unknown
// codes are kept intact (code, HTTP status, retryable, detail) and receive a
// generic hint instead of failing.
func FromServerError(se *ipc.ServerError) Info {
	if se == nil {
		return Info{}
	}
	status := se.HTTPStatus
	if status == 0 {
		status = se.StatusCode
	}
	code := strings.TrimSpace(se.Code)
	name := strings.TrimSpace(se.Name)
	info := Info{
		Code:       code,
		Name:       name,
		HTTPStatus: status,
		Detail:     se.Detail,
	}
	if se.Retryable != nil {
		info.Retryable = *se.Retryable
	}
	// Envelope-shaped errors ({"error":{"code","message"}}) carry their text
	// in Message; only surface it as detail when it adds information beyond
	// the code or the name.
	if info.Detail == "" && se.Message != "" && se.Message != se.Code && se.Message != se.Name &&
		se.Message != code && se.Message != name {
		info.Detail = se.Message
	}
	// A non-JSON error body (proxy page, plain text) has no detail field; keep
	// a bounded snippet so the operator still sees what came back.
	if info.Detail == "" && info.Code == "" && info.Name == "" && len(se.Raw) > 0 {
		info.Detail = snippet(string(se.Raw), maxDetailRunes)
	}
	e := lookup(info.Code)
	if info.Name == "" {
		info.Name = e.Name
	}
	info.Description = e.Description
	info.Hint = e.Hint
	if info.Hint == "" {
		info.Hint = fallbackHint(info.Code, info.HTTPStatus)
	}
	return info
}

// Describe returns the catalog description and hint for code. It reports
// false for codes outside the catalog (CO_*, SV_*, NP_* and EPERM).
func Describe(code string) (description, hint string, known bool) {
	e := lookup(code)
	if e.Name == "" && e.Description == "" && e.Hint == "" {
		return "", "", false
	}
	return e.Description, e.Hint, true
}

func lookup(code string) entry {
	if code == "" {
		return entry{}
	}
	if e, ok := catalog[strings.ToUpper(code)]; ok {
		return e
	}
	return entry{}
}

// fallbackHint returns a generic next-step hint for codes that are not in the
// catalog (for example a code added by a newer server).
func fallbackHint(code string, status int) string {
	switch {
	case code == "":
		return statusHint(status)
	case strings.HasPrefix(code, "CO_"):
		return "Console の認証・権限・対象の状態を確認し、detail を参照してください。"
	case strings.HasPrefix(code, "SV_"):
		return "リクエスト内容とサーバーの状態を確認し、detail を参照してください。"
	case strings.HasPrefix(code, "NP_"):
		return "Node（SNP）の状態と detail を確認し、必要なら再試行してください。"
	case status != 0:
		return statusHint(status)
	default:
		return "サーバーが返した detail を確認してください。"
	}
}

func statusHint(status int) string {
	switch {
	case status == 0:
		return ""
	case status == 401 || status == 403:
		return "認証・権限を確認してください。"
	case status == 404:
		return "URL とエンドポイントのパスを確認してください。"
	case status == 429:
		return "Retry-After を待ってから再試行してください。"
	case status >= 500:
		return "サーバーの状態を確認し、時間をおいて再試行してください。"
	default:
		return "サーバーが返した detail を確認してください。"
	}
}

func snippet(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" || maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…"
}

// WriteHuman writes info as escaped, human-readable lines. prefix (for
// example "suzumectl: ") is prepended to the first line. Every dynamic value
// goes through EscapeControl, so neither server data nor user input can send
// raw control characters to the terminal.
func WriteHuman(w io.Writer, prefix string, info Info) error {
	var b strings.Builder
	b.WriteString(prefix)
	code := EscapeControl(info.Code)
	name := EscapeControl(info.Name)
	switch {
	case code != "":
		b.WriteString(code)
		if name != "" && name != code {
			b.WriteString(" [")
			b.WriteString(name)
			b.WriteString("]")
		}
		fmt.Fprintf(&b, " (HTTP %d, retryable=%t)", info.HTTPStatus, info.Retryable)
	case name != "":
		fmt.Fprintf(&b, "%s (HTTP %d, retryable=%t)", name, info.HTTPStatus, info.Retryable)
	default:
		fmt.Fprintf(&b, "server error (HTTP %d, retryable=%t)", info.HTTPStatus, info.Retryable)
	}
	if desc := EscapeControl(info.Description); desc != "" {
		b.WriteString(": ")
		b.WriteString(desc)
	}
	b.WriteString("\n")
	if d := EscapeControl(strings.TrimSpace(info.Detail)); d != "" {
		b.WriteString("  detail: ")
		b.WriteString(d)
		b.WriteString("\n")
	}
	if h := EscapeControl(strings.TrimSpace(info.Hint)); h != "" {
		b.WriteString("  hint: ")
		b.WriteString(h)
		b.WriteString("\n")
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write error output: %w", err)
	}
	return nil
}

// jsonError is the machine-readable error object of --json mode. The field
// set (code, http_status, retryable, detail, hint) is the stable contract.
type jsonError struct {
	Code       string `json:"code"`
	HTTPStatus int    `json:"http_status"`
	Retryable  bool   `json:"retryable"`
	Detail     string `json:"detail"`
	Hint       string `json:"hint"`
}

type jsonEnvelope struct {
	Error jsonError `json:"error"`
}

// WriteJSON writes the machine-readable error envelope {"error":{...}} with a
// trailing newline. String fields are sanitized so non-printable runes are
// never written raw.
func WriteJSON(w io.Writer, info Info) error {
	env := jsonEnvelope{Error: jsonError{
		Code:       SanitizeJSONString(info.Code),
		HTTPStatus: info.HTTPStatus,
		Retryable:  info.Retryable,
		Detail:     SanitizeJSONString(info.Detail),
		Hint:       SanitizeJSONString(info.Hint),
	}}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		return fmt.Errorf("write error JSON: %w", err)
	}
	return nil
}

// EscapeControl renders s safe for terminal output: control characters
// (C0, DEL, C1), backslash and other non-printable runes are replaced with
// visible escape sequences so neither user input nor server data can drive
// the terminal.
func EscapeControl(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "\\x%02x", s[i])
			i++
			continue
		}
		i += size
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		case !strconv.IsPrint(r):
			if r <= 0xffff {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				fmt.Fprintf(&b, "\\U%08x", r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// SanitizeJSONString replaces non-printable runes (other than C0 controls,
// which the JSON encoder escapes itself) with textual \uXXXX or \UXXXXXXXX
// escapes so a re-encoded JSON string never carries raw C1, bidi or other
// non-printable runes.
func SanitizeJSONString(s string) string {
	if utf8.ValidString(s) && jsonStringSafe(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			b.WriteString(`\ufffd`)
		case r < 0x20 || strconv.IsPrint(r):
			b.WriteRune(r)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	return b.String()
}

func jsonStringSafe(s string) bool {
	for _, r := range s {
		if r < 0x20 {
			continue
		}
		if !strconv.IsPrint(r) {
			return false
		}
	}
	return true
}

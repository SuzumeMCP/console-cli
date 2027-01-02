package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

// writeError prints err to w with every control character escaped, so server
// error details or user input can never inject terminal escape sequences.
func writeError(w io.Writer, err error) {
	if err == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "suzumectl: %s\n", escapeControl(err.Error()))
	if ipc.IsSocketMissing(err) {
		_, _ = fmt.Fprintln(w, "hint: the SuzumeMCP Server console socket was not found; check that the server is running and that --socket / SUZUMECTL_SOCKET points to it.")
	}
}

// escapeControl renders s safe for terminal output: control characters
// (C0, DEL, C1), backslash and other non-printable runes are replaced with
// visible escape sequences so neither user input nor server data can drive
// the terminal.
func escapeControl(s string) string {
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

// writeRawJSON writes a successful server response as machine-readable JSON.
// Normally the server's JSON is emitted verbatim ("as-is"). A valid response
// that nevertheless contains raw control or non-printable runes (for example
// C1 controls inside a string, which JSON allows unescaped) is re-encoded
// with those runes replaced by visible escapes, so the terminal never
// receives raw control bytes.
func writeRawJSON(w io.Writer, resp *ipc.Response) error {
	if resp == nil {
		return fmt.Errorf("server returned no response")
	}
	trimmed := bytes.TrimSpace(resp.Body)
	if len(trimmed) == 0 {
		return fmt.Errorf("server returned an empty response")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("server response is not valid JSON: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("server response contains trailing data after JSON")
	}
	out := trimmed
	if !utf8.Valid(trimmed) || !jsonValueSafe(v) {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(sanitizeJSONValue(v)); err != nil {
			return fmt.Errorf("encode sanitized JSON: %w", err)
		}
		out = bytes.TrimRight(buf.Bytes(), "\n")
	}
	line := make([]byte, 0, len(out)+1)
	line = append(line, out...)
	line = append(line, '\n')
	if _, err := w.Write(line); err != nil {
		return fmt.Errorf("write JSON output: %w", err)
	}
	return nil
}

// jsonValueSafe reports whether every string in v can be printed as JSON text
// without raw terminal control characters. C0 controls are fine because JSON
// source encodes them; runes that JSON may carry raw (DEL, C1, bidi controls
// and other non-printable runes) are not.
func jsonValueSafe(v any) bool {
	switch x := v.(type) {
	case string:
		if !utf8.ValidString(x) {
			return false
		}
		for _, r := range x {
			if r < 0x20 {
				continue
			}
			if !strconv.IsPrint(r) {
				return false
			}
		}
		return true
	case []any:
		for _, e := range x {
			if !jsonValueSafe(e) {
				return false
			}
		}
		return true
	case map[string]any:
		for k, e := range x {
			if !jsonValueSafe(k) || !jsonValueSafe(e) {
				return false
			}
		}
		return true
	default:
		return true
	}
}

// sanitizeJSONValue replaces non-printable runes (other than C0 controls,
// which the JSON encoder escapes itself) with textual \uXXXX or \UXXXXXXXX
// escapes.
func sanitizeJSONValue(v any) any {
	switch x := v.(type) {
	case string:
		return sanitizeJSONString(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = sanitizeJSONValue(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[sanitizeJSONString(k)] = sanitizeJSONValue(e)
		}
		return out
	default:
		return v
	}
}

func sanitizeJSONString(s string) string {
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

func formatUnixTime(sec int64) string {
	if sec <= 0 {
		return "-"
	}
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}

func formatRemaining(sec int64) string {
	if sec <= 0 {
		return "expired"
	}
	d := time.Duration(sec) * time.Second
	h := int64(d / time.Hour)
	m := int64((d % time.Hour) / time.Minute)
	s := int64((d % time.Minute) / time.Second)
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%02dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func warningLevel(pw phishingWarning) string {
	if strings.TrimSpace(pw.Level) == "" {
		return "none"
	}
	return pw.Level
}

func warningNeedsDetail(pw phishingWarning) bool {
	lvl := warningLevel(pw)
	return (lvl != "none" && lvl != "") || strings.TrimSpace(pw.MessageJA) != ""
}

func escapeAll(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = escapeControl(v)
	}
	return out
}

func joinOrDash(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(escapeAll(values), ", ")
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func writePhishingLines(b *strings.Builder, indent string, pw phishingWarning) {
	level := escapeControl(warningLevel(pw))
	if len(pw.Reasons) > 0 {
		fmt.Fprintf(b, "%sphishing_warning: %s (%s)\n", indent, level, strings.Join(escapeAll(pw.Reasons), ", "))
	} else {
		fmt.Fprintf(b, "%sphishing_warning: %s\n", indent, level)
	}
	if strings.TrimSpace(pw.MessageJA) != "" {
		fmt.Fprintf(b, "%s  %s\n", indent, escapeControl(pw.MessageJA))
	}
}

func writeDecideResult(w io.Writer, res decideResult) error {
	heading := "OAuth authorization decision recorded"
	switch res.Decision {
	case "approved":
		heading = "OAuth authorization approved"
	case "denied":
		heading = "OAuth authorization denied"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", heading)
	fmt.Fprintf(&b, "  request_id: %s\n", escapeControl(res.RequestID))
	fmt.Fprintf(&b, "  decision: %s\n", escapeControl(res.Decision))
	fmt.Fprintf(&b, "  client_id: %s\n", escapeControl(res.ClientID))
	fmt.Fprintf(&b, "  redirect_uri: %s\n", escapeControl(res.RedirectURI))
	fmt.Fprintf(&b, "  decided_at: %s\n", formatUnixTime(res.DecidedAt))
	fmt.Fprintf(&b, "  acknowledged_redirect_host: %t\n", res.AcknowledgedRedirectHost)
	writePhishingLines(&b, "  ", res.PhishingWarning)
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func writeDCRPending(w io.Writer, views []dcrClientView) error {
	if len(views) == 0 {
		_, err := io.WriteString(w, "No pending DCR clients.\nNo dynamic client registrations are waiting for approval.\n")
		if err != nil {
			return fmt.Errorf("write output: %w", err)
		}
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CLIENT ID\tCLIENT NAME\tREDIRECT HOSTS\tSCOPE\tREMAINING\tWARNING")
	var warnings []dcrClientView
	for _, v := range views {
		name := escapeControl(v.ClientName)
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			dashIfEmpty(escapeControl(v.ClientID)),
			name,
			joinOrDash(v.RedirectHosts),
			dashIfEmpty(escapeControl(v.Scope)),
			formatRemaining(v.RemainingSec),
			escapeControl(warningLevel(v.PhishingWarning)))
		if warningNeedsDetail(v.PhishingWarning) {
			warnings = append(warnings, v)
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if len(warnings) > 0 {
		if _, err := io.WriteString(w, "\nWarnings:\n"); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
		for _, v := range warnings {
			pw := v.PhishingWarning
			detail := escapeControl(warningLevel(pw))
			if len(pw.Reasons) > 0 {
				detail += " [" + strings.Join(escapeAll(pw.Reasons), ", ") + "]"
			}
			if _, err := fmt.Fprintf(w, "  %s: warning=%s\n", escapeControl(v.ClientID), detail); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
			if strings.TrimSpace(pw.MessageJA) != "" {
				if _, err := fmt.Fprintf(w, "    %s\n", escapeControl(pw.MessageJA)); err != nil {
					return fmt.Errorf("write output: %w", err)
				}
			}
		}
	}
	return nil
}

func writeDCRViewResult(w io.Writer, heading string, view dcrClientView) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", heading)
	fmt.Fprintf(&b, "  client_id: %s\n", escapeControl(view.ClientID))
	fmt.Fprintf(&b, "  client_name: %s\n", dashIfEmpty(escapeControl(view.ClientName)))
	if view.ClientURI != "" {
		fmt.Fprintf(&b, "  client_uri: %s\n", escapeControl(view.ClientURI))
	}
	if view.RegistrationMethod != "" {
		fmt.Fprintf(&b, "  registration_method: %s\n", escapeControl(view.RegistrationMethod))
	}
	if view.RegistrationStatus != "" {
		fmt.Fprintf(&b, "  registration_status: %s\n", escapeControl(view.RegistrationStatus))
	}
	fmt.Fprintf(&b, "  redirect_uris: %s\n", joinOrDash(view.RedirectURIs))
	fmt.Fprintf(&b, "  redirect_hosts: %s\n", joinOrDash(view.RedirectHosts))
	fmt.Fprintf(&b, "  grant_types: %s\n", joinOrDash(view.GrantTypes))
	fmt.Fprintf(&b, "  scope: %s\n", dashIfEmpty(escapeControl(view.Scope)))
	if view.ApprovedBy != "" {
		fmt.Fprintf(&b, "  approved_by: %s\n", escapeControl(view.ApprovedBy))
	}
	if view.ApprovedAt > 0 {
		fmt.Fprintf(&b, "  approved_at: %s\n", formatUnixTime(view.ApprovedAt))
	}
	writePhishingLines(&b, "  ", view.PhishingWarning)
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

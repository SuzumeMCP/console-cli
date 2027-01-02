package main

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/SuzumeMCP/console-cli/internal/errfmt"
	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

// writeErrorTo prints err to w. SuzumeMCP server errors are rendered through
// internal/errfmt (code, HTTP status, retryable, bounded and escaped detail,
// description and next-step hint). With --json active every error is written
// as the machine-readable {"error":{...}} envelope on stderr. Other errors
// keep the plain "suzumectl: ..." form with control characters escaped, plus
// the missing-socket hint.
func writeErrorTo(w io.Writer, err error, asJSON bool) {
	if err == nil {
		return
	}
	if asJSON {
		info, ok := errfmt.FromError(err)
		if !ok {
			info = errfmt.Info{Detail: err.Error()}
			var ue *usageError
			if stderrors.As(err, &ue) {
				info.Hint = "Run 'suzumectl help' for usage."
			}
		}
		_ = errfmt.WriteJSON(w, info)
		return
	}
	if info, ok := errfmt.FromError(err); ok {
		_ = errfmt.WriteHuman(w, "suzumectl: ", info)
		return
	}
	_, _ = fmt.Fprintf(w, "suzumectl: %s\n", escapeControl(err.Error()))
	if ipc.IsSocketMissing(err) {
		_, _ = fmt.Fprintln(w, "hint: the SuzumeMCP Server console socket was not found; check that the server is running and that --socket / SUZUMECTL_SOCKET points to it.")
	}
}

// escapeControl renders s safe for terminal output. It is a thin wrapper around
// errfmt.EscapeControl shared by the renderers of this package.
func escapeControl(s string) string { return errfmt.EscapeControl(s) }

// writeRawJSON writes a successful server response as machine-readable JSON.
// Normally the server's JSON is emitted verbatim ("as-is"); see
// writeSanitizedJSON for the control-character handling.
func writeRawJSON(w io.Writer, resp *ipc.Response) error {
	if resp == nil {
		return fmt.Errorf("server returned no response")
	}
	return writeSanitizedJSON(w, resp.Body)
}

// writeSanitizedJSON writes a JSON response body as machine-readable JSON.
// Normally the server's JSON is emitted verbatim ("as-is"). A valid response
// that nevertheless contains raw control or non-printable runes (for example
// C1 controls inside a string, which JSON allows unescaped) is re-encoded
// with those runes replaced by visible escapes, so the terminal never
// receives raw control bytes.
func writeSanitizedJSON(w io.Writer, body []byte) error {
	trimmed := bytes.TrimSpace(body)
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
	if _, err := w.Write(out); err != nil {
		return fmt.Errorf("write JSON output: %w", err)
	}
	if _, err := w.Write([]byte{'\n'}); err != nil {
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
	return errfmt.SanitizeJSONString(s)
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

// limitOrder is the canonical display order of GET /api/v0/meta limits
// (discovery.MetaLimits). Unknown limits are appended in sorted order.
var limitOrder = []string{
	"pre_signature_body_max_bytes",
	"max_body_bytes",
	"chunk_max_bytes",
	"content_max_bytes",
	"events_long_poll_max_sec",
	"storage_max_bytes",
}

// profileOrder is the canonical display order of GET /api/v0/meta profiles
// (discovery.MetaProfiles). Unknown profiles are appended in sorted order.
var profileOrder = []string{"mcp", "console", "api", "board"}

// writeMetaDocument renders GET /api/v0/meta for humans. Every dynamic value
// passes through escapeControl.
func writeMetaDocument(w io.Writer, doc *metaDocument) error {
	var b strings.Builder
	b.WriteString("SuzumeMCP server meta\n")
	fmt.Fprintf(&b, "  server.name: %s\n", escapeControl(dashIfEmpty(doc.Server.Name)))
	fmt.Fprintf(&b, "  server.version: %s\n", escapeControl(dashIfEmpty(doc.Server.Version)))
	fmt.Fprintf(&b, "  server.commit: %s\n", escapeControl(dashIfEmpty(doc.Server.Commit)))
	fmt.Fprintf(&b, "  server.build_time: %s\n", escapeControl(dashIfEmpty(doc.Server.BuildTime)))
	fmt.Fprintf(&b, "  api_version: %s\n", escapeControl(dashIfEmpty(doc.APIVersion)))
	fmt.Fprintf(&b, "  time: %s\n", escapeControl(dashIfEmpty(doc.Time)))

	b.WriteString("\nProfiles:\n")
	if len(doc.Profiles) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, name := range metaKeys(doc.Profiles, profileOrder) {
		p := doc.Profiles[name]
		fmt.Fprintf(&b, "  %s: version=%s status=%s mandatory=%t endpoint=%s\n",
			escapeControl(name),
			escapeControl(dashIfEmpty(p.Version)),
			escapeControl(dashIfEmpty(p.Status)),
			p.Mandatory,
			escapeControl(dashIfEmpty(p.Endpoint)))
	}

	fmt.Fprintf(&b, "\nFeatures (%d):\n", len(doc.Features))
	if len(doc.Features) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, name := range metaKeys(doc.Features, nil) {
		fmt.Fprintf(&b, "  %s: %s\n", escapeControl(name), escapeControl(formatMetaValue(doc.Features[name])))
	}

	fmt.Fprintf(&b, "\nLimits (%d):\n", len(doc.Limits))
	if len(doc.Limits) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, name := range metaKeys(doc.Limits, limitOrder) {
		fmt.Fprintf(&b, "  %s: %s\n", escapeControl(name), escapeControl(formatMetaValue(doc.Limits[name])))
	}

	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// metaKeys returns the keys of m: the canonical order first (only keys that
// exist in m), then any remaining keys sorted alphabetically.
func metaKeys[V any](m map[string]V, canonical []string) []string {
	seen := make(map[string]bool, len(m))
	out := make([]string, 0, len(m))
	for _, k := range canonical {
		if _, ok := m[k]; ok && !seen[k] {
			out = append(out, k)
			seen[k] = true
		}
	}
	var extras []string
	for k := range m {
		if !seen[k] {
			extras = append(extras, k)
		}
	}
	sort.Strings(extras)
	return append(out, extras...)
}

// formatMetaValue renders one features / limits value (bool, string, number,
// array or object) as text. Passing the result through escapeControl makes it
// safe for the terminal.
func formatMetaValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case string:
		return x
	default:
		data, err := json.Marshal(x)
		if err != nil {
			return "?"
		}
		return string(data)
	}
}

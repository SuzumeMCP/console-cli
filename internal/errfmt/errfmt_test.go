package errfmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

func TestCatalogCompleteness(t *testing.T) {
	counts := map[string]int{}
	for code, e := range catalog {
		switch {
		case code == "EPERM":
			counts["EPERM"]++
		case strings.HasPrefix(code, "CO_"), strings.HasPrefix(code, "SV_"), strings.HasPrefix(code, "NP_"):
			counts[strings.SplitN(code, "_", 2)[0]]++
		default:
			t.Errorf("catalog code %q has an unexpected namespace", code)
		}
		if e.Name == "" {
			t.Errorf("catalog %s: empty Name", code)
		}
		if e.Description == "" {
			t.Errorf("catalog %s: empty Description", code)
		}
		if e.Hint == "" {
			t.Errorf("catalog %s: empty Hint", code)
		}
	}
	want := map[string]int{"CO": 14, "SV": 58, "NP": 55, "EPERM": 1}
	for ns, n := range want {
		if counts[ns] != n {
			t.Errorf("namespace %s has %d entries, want %d", ns, counts[ns], n)
		}
	}
	if len(catalog) != 128 {
		t.Errorf("catalog has %d entries, want 128", len(catalog))
	}

	// Every CO_* code of the server catalog must be known.
	coCodes := []string{
		"CO_AUT201", "CO_AUT202", "CO_AUT203", "CO_AUT204", "CO_AUT205", "CO_AUT206",
		"CO_AUT207", "CO_AUT208", "CO_AUT501", "CO_CFG101", "CO_RES301", "CO_RES401",
		"CO_RES402", "CO_SSE201",
	}
	for _, code := range coCodes {
		if _, _, ok := Describe(code); !ok {
			t.Errorf("Describe(%s) not known", code)
		}
	}
}

func TestDescribeKeyCodes(t *testing.T) {
	cases := []struct {
		code     string
		wantDesc []string
		wantHint []string
	}{
		{"CO_AUT205", []string{"セッション期限切れ", "未認証"}, []string{"再ログイン"}},
		{"CO_AUT203", []string{"CSRF", "Origin"}, []string{"CSRF"}},
		{"CO_AUT208", []string{"DPoP-Nonce"}, []string{"DPoP-Nonce", "再試行"}},
		{"CO_AUT202", []string{"reauth"}, []string{"reauth"}},
		{"CO_AUT501", []string{"レート制限"}, []string{"Retry-After"}},
		{"EPERM", []string{"権限"}, []string{"sudo -u suzumemcp", "root"}},
		{"SV_REQ102", []string{"パラメータ"}, []string{"detail"}},
		{"SV_OAU202", []string{"アクセストークン", "期限切れ"}, []string{"再試行"}},
		{"SV_FIL301", []string{"ファイル"}, []string{"パス"}},
		{"SV_SYS501", []string{"レート制限"}, []string{"Retry-After"}},
		{"NP_AUT201", []string{"署名"}, []string{"鍵"}},
		{"NP_SYS801", []string{"レート制限"}, []string{"Retry-After"}},
	}
	for _, tc := range cases {
		desc, hint, ok := Describe(tc.code)
		if !ok {
			t.Errorf("Describe(%s) not known", tc.code)
			continue
		}
		for _, w := range tc.wantDesc {
			if !strings.Contains(desc, w) {
				t.Errorf("%s description %q missing %q", tc.code, desc, w)
			}
		}
		for _, w := range tc.wantHint {
			if !strings.Contains(hint, w) {
				t.Errorf("%s hint %q missing %q", tc.code, hint, w)
			}
		}
	}
	if desc, hint, ok := Describe("ZZ_FUTURE999"); ok || desc != "" || hint != "" {
		t.Errorf("unknown code: Describe returned %q, %q, %v", desc, hint, ok)
	}
	if _, _, ok := Describe(""); ok {
		t.Errorf("empty code must not be known")
	}
}

func TestFromServerErrorCatalog(t *testing.T) {
	retry := false
	se := &ipc.ServerError{
		StatusCode: 401,
		Code:       "CO_AUT205",
		Name:       "CONSOLE_SESSION_EXPIRED",
		HTTPStatus: 401,
		Retryable:  &retry,
		Detail:     "session expired",
	}
	info := FromServerError(se)
	if info.Code != "CO_AUT205" || info.Name != "CONSOLE_SESSION_EXPIRED" {
		t.Errorf("code/name = %q/%q", info.Code, info.Name)
	}
	if info.HTTPStatus != 401 || info.Retryable {
		t.Errorf("status/retryable = %d/%v", info.HTTPStatus, info.Retryable)
	}
	if info.Detail != "session expired" {
		t.Errorf("detail = %q", info.Detail)
	}
	if !strings.Contains(info.Description, "セッション期限切れ") || !strings.Contains(info.Description, "未認証") {
		t.Errorf("description = %q", info.Description)
	}
	if !strings.Contains(info.Hint, "再ログイン") {
		t.Errorf("hint = %q", info.Hint)
	}

	// Catalog name fills in when the server omitted it; retryable=true is kept.
	yes := true
	info = FromServerError(&ipc.ServerError{
		StatusCode: 401, Code: "CO_AUT208", HTTPStatus: 401, Retryable: &yes, Detail: "dpop nonce",
	})
	if info.Name != "CONSOLE_USE_DPOP_NONCE" {
		t.Errorf("name = %q, want catalog name", info.Name)
	}
	if !info.Retryable {
		t.Errorf("retryable = false, want true")
	}
	if !strings.Contains(info.Hint, "DPoP-Nonce") {
		t.Errorf("hint = %q", info.Hint)
	}

	// StatusCode is used when the error object carries no http_status.
	info = FromServerError(&ipc.ServerError{StatusCode: 403, Code: "CO_AUT203"})
	if info.HTTPStatus != 403 {
		t.Errorf("http status = %d, want 403", info.HTTPStatus)
	}
	if FromServerError(nil) != (Info{}) {
		t.Errorf("nil ServerError should give the zero Info")
	}
}

func TestFromServerErrorUnknownCode(t *testing.T) {
	yes := true
	se := &ipc.ServerError{
		StatusCode: 418, Code: "XX_FUTURE999", Name: "FUTURE_ERROR",
		HTTPStatus: 418, Retryable: &yes, Detail: "future detail",
	}
	info := FromServerError(se)
	if info.Code != "XX_FUTURE999" || info.Name != "FUTURE_ERROR" || info.HTTPStatus != 418 || !info.Retryable || info.Detail != "future detail" {
		t.Errorf("unknown code fields not preserved: %+v", info)
	}
	if info.Description != "" {
		t.Errorf("unknown code description = %q, want empty", info.Description)
	}
	if info.Hint == "" {
		t.Errorf("unknown code should still get a generic hint")
	}

	// A future code in a known namespace gets that namespace's generic hint.
	info = FromServerError(&ipc.ServerError{StatusCode: 403, Code: "NP_ZZZ999", HTTPStatus: 403})
	if !strings.Contains(info.Hint, "Node") {
		t.Errorf("NP fallback hint = %q", info.Hint)
	}
	// A completely unknown namespace with no status falls back to detail.
	info = FromServerError(&ipc.ServerError{Code: "ZZZ999"})
	if !strings.Contains(info.Hint, "detail") {
		t.Errorf("unknown namespace hint = %q", info.Hint)
	}

	// Lower-case code still resolves through the catalog.
	info = FromServerError(&ipc.ServerError{StatusCode: 400, Code: "sv_req102", HTTPStatus: 400})
	if info.Name != "INVALID_PARAMETER" || info.Description == "" {
		t.Errorf("lower-case code lookup failed: %+v", info)
	}
}

func TestFromServerErrorParsedBodies(t *testing.T) {
	// Catalog shape.
	se := ipc.ParseServerError(400, []byte(`{"code":"SV_REQ102","name":"INVALID_PARAMETER","http_status":400,"retryable":false,"detail":"acknowledge_redirect_host is required"}`))
	info := FromServerError(se)
	if info.Code != "SV_REQ102" || info.Name != "INVALID_PARAMETER" || info.HTTPStatus != 400 || info.Retryable {
		t.Errorf("catalog body: %+v", info)
	}
	if info.Detail != "acknowledge_redirect_host is required" {
		t.Errorf("detail = %q", info.Detail)
	}
	if info.Hint == "" || info.Description == "" {
		t.Errorf("catalog body missing description/hint: %+v", info)
	}

	// Envelope shape {"error":{"code","message"}}.
	se = ipc.ParseServerError(403, []byte(`{"error":{"code":"CO_AUT203","message":"origin mismatch"}}`))
	info = FromServerError(se)
	if info.Code != "CO_AUT203" || info.HTTPStatus != 403 || info.Detail != "origin mismatch" {
		t.Errorf("envelope body: %+v", info)
	}
	if !strings.Contains(info.Description, "CSRF") || !strings.Contains(info.Hint, "オリジン") {
		t.Errorf("envelope body description/hint: %+v", info)
	}

	// EPERM peer denial shape.
	se = ipc.ParseServerError(403, []byte(`{"error":"EPERM","code":"EPERM","http_status":403,"detail":"peer uid is not allowed to use the console socket"}`))
	info = FromServerError(se)
	if info.Code != "EPERM" || info.Name != "EPERM" || !strings.Contains(info.Hint, "sudo -u suzumemcp") || !strings.Contains(info.Hint, "root") {
		t.Errorf("EPERM body: %+v", info)
	}
	if info.Detail != "peer uid is not allowed to use the console socket" {
		t.Errorf("EPERM detail = %q", info.Detail)
	}

	// Non-JSON body: bounded snippet as detail, generic status hint.
	se = ipc.ParseServerError(502, []byte("bad gateway\n"))
	info = FromServerError(se)
	if info.Code != "" || info.HTTPStatus != 502 || info.Detail != "bad gateway" {
		t.Errorf("non-JSON body: %+v", info)
	}
	if info.Hint == "" {
		t.Errorf("non-JSON body should get a status hint")
	}

	// A huge non-JSON body is truncated to the rune budget, not kept whole.
	big := strings.Repeat("あ", maxDetailRunes*3)
	info = FromServerError(ipc.ParseServerError(503, []byte(big)))
	if n := utf8.RuneCountInString(info.Detail); n > maxDetailRunes+1 {
		t.Errorf("detail has %d runes, want <= %d", n, maxDetailRunes+1)
	}
	if !strings.HasSuffix(info.Detail, "…") {
		t.Errorf("truncated detail should end with an ellipsis: %q", info.Detail[len(info.Detail)-12:])
	}

	// JSON object with a message but no code/name: message becomes detail.
	info = FromServerError(ipc.ParseServerError(500, []byte(`{"message":"oops"}`)))
	if info.Detail != "oops" || info.HTTPStatus != 500 {
		t.Errorf("message-only body: %+v", info)
	}
}

func TestFromError(t *testing.T) {
	if _, ok := FromError(nil); ok {
		t.Errorf("FromError(nil) reported ok")
	}
	if _, ok := FromError(errors.New("boom")); ok {
		t.Errorf("FromError(plain error) reported ok")
	}
	se := &ipc.ServerError{StatusCode: 401, Code: "CO_AUT205", HTTPStatus: 401, Detail: "expired"}
	info, ok := FromError(fmt.Errorf("wrapped: %w", se))
	if !ok || info.Code != "CO_AUT205" {
		t.Errorf("FromError(wrapped ServerError) = %+v, %v", info, ok)
	}
}

func assertNoRawControl(t *testing.T, s string) {
	t.Helper()
	for _, r := range s {
		if r == '\n' {
			continue
		}
		if r < 0x20 || r == 0x7f || r == 0x9b || r == 0x202e {
			t.Errorf("output contains raw control rune %U: %q", r, s)
		}
	}
}

func TestWriteHuman(t *testing.T) {
	var buf bytes.Buffer
	info := Info{
		Code:        "SV_REQ102",
		Name:        "INVALID_PARAMETER",
		HTTPStatus:  400,
		Retryable:   false,
		Detail:      "bad \x1b[31mdetail\u009b\u202e",
		Description: "パラメータの型・範囲・形式が不正",
		Hint:        "detail を確認してください\u009b",
	}
	if err := WriteHuman(&buf, "suzumectl: ", info); err != nil {
		t.Fatalf("WriteHuman: %v", err)
	}
	out := buf.String()
	assertNoRawControl(t, out)
	for _, want := range []string{
		"suzumectl: SV_REQ102 [INVALID_PARAMETER] (HTTP 400, retryable=false): パラメータの型・範囲・形式が不正\n",
		"  detail: bad \\x1b[31mdetail\\u009b\\u202e\n",
		"  hint: detail を確認してください\\u009b\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("human output missing %q:\n%s", want, out)
		}
	}

	// Unknown code: no description, fields preserved.
	buf.Reset()
	info = Info{Code: "ZZ_ABC999", HTTPStatus: 418, Retryable: true, Detail: "mystery"}
	if err := WriteHuman(&buf, "suzumectl: ", info); err != nil {
		t.Fatalf("WriteHuman unknown: %v", err)
	}
	out = buf.String()
	if !strings.HasPrefix(out, "suzumectl: ZZ_ABC999 (HTTP 418, retryable=true)\n") {
		t.Errorf("unknown code first line = %q", out)
	}
	if !strings.Contains(out, "  detail: mystery\n") {
		t.Errorf("unknown code detail missing: %q", out)
	}

	// No code at all (non-JSON error response).
	buf.Reset()
	info = Info{HTTPStatus: 502, Detail: "bad gateway", Hint: "サーバーの状態を確認してください。"}
	if err := WriteHuman(&buf, "suzumectl: ", info); err != nil {
		t.Fatalf("WriteHuman no code: %v", err)
	}
	out = buf.String()
	if !strings.HasPrefix(out, "suzumectl: server error (HTTP 502, retryable=false)\n") {
		t.Errorf("no-code first line = %q", out)
	}
	if !strings.Contains(out, "  hint: サーバーの状態を確認してください。\n") {
		t.Errorf("no-code hint missing: %q", out)
	}

	// Code and name from a hostile server are escaped; Name equal to Code is
	// not printed twice.
	buf.Reset()
	evil := Info{Code: "X\x1b[31m", Name: "N\u009b", HTTPStatus: 400}
	if err := WriteHuman(&buf, "suzumectl: ", evil); err != nil {
		t.Fatalf("WriteHuman evil: %v", err)
	}
	out = buf.String()
	assertNoRawControl(t, out)
	if !strings.Contains(out, `X\x1b[31m [N\u009b]`) {
		t.Errorf("evil code/name not escaped: %q", out)
	}
	buf.Reset()
	same := Info{Code: "EPERM", Name: "EPERM", HTTPStatus: 403}
	if err := WriteHuman(&buf, "suzumectl: ", same); err != nil {
		t.Fatalf("WriteHuman same: %v", err)
	}
	if strings.Contains(buf.String(), "EPERM [EPERM]") {
		t.Errorf("name equal to code should not be repeated: %q", buf.String())
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	info := Info{
		Code:       "CO_AUT205",
		Name:       "CONSOLE_SESSION_EXPIRED",
		HTTPStatus: 401,
		Retryable:  true,
		Detail:     "line1\n\x1b[31m\u009b\u202e",
		Hint:       "再ログインしてください\u009b",
	}
	if err := WriteJSON(&buf, info); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	raw := buf.Bytes()
	if !json.Valid(raw) {
		t.Fatalf("output is not valid JSON: %q", raw)
	}
	wire := string(raw)
	if !strings.HasSuffix(wire, "\n") {
		t.Errorf("JSON output should end with a newline")
	}
	// Wire bytes never contain raw control or non-printable characters.
	for _, rawSeq := range []string{"\x1b", "\x07", "\u009b", "\u202e"} {
		if strings.Contains(wire, rawSeq) {
			t.Errorf("JSON wire output contains raw %q: %q", rawSeq, wire)
		}
	}
	if !strings.Contains(wire, `\u001b`) {
		t.Errorf("C0 escape missing from JSON wire output: %q", wire)
	}
	if !strings.Contains(wire, `\\u009b`) || !strings.Contains(wire, `\\u202e`) {
		t.Errorf("non-printable runes should be text-escaped in JSON wire output: %q", wire)
	}

	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(top) != 1 {
		t.Errorf("top-level keys = %v, want only \"error\"", top)
	}
	errObj, ok := top["error"].(map[string]any)
	if !ok {
		t.Fatalf("error is not an object: %v", top)
	}
	if len(errObj) != 5 {
		t.Errorf("error keys = %v, want exactly code, http_status, retryable, detail, hint", errObj)
	}
	for _, k := range []string{"code", "http_status", "retryable", "detail", "hint"} {
		if _, ok := errObj[k]; !ok {
			t.Errorf("error object missing key %q: %v", k, errObj)
		}
	}
	if errObj["code"] != "CO_AUT205" || errObj["http_status"] != float64(401) || errObj["retryable"] != true {
		t.Errorf("error object fields = %v", errObj)
	}
	detail, _ := errObj["detail"].(string)
	if !strings.Contains(detail, "line1") || strings.ContainsRune(detail, '\u009b') || strings.ContainsRune(detail, '\u202e') {
		t.Errorf("decoded detail = %q", detail)
	}
	if hint, _ := errObj["hint"].(string); !strings.Contains(hint, "再ログイン") || strings.ContainsRune(hint, '\u009b') {
		t.Errorf("decoded hint = %q", hint)
	}
	// Name is a human-output aid only and is not part of the JSON contract.
	if _, ok := errObj["name"]; ok {
		t.Errorf("error object must not include name: %v", errObj)
	}
}

func TestEscapeControl(t *testing.T) {
	in := "ok\x1b[31mred\x07\n\t\\\x7f\u009b\u202e\uffff"
	got := EscapeControl(in)
	for _, raw := range []string{"\x1b", "\x07", "\x7f", "\u009b", "\u202e", "\uffff"} {
		if strings.Contains(got, raw) {
			t.Errorf("EscapeControl left raw %q in %q", raw, got)
		}
	}
	for _, want := range []string{`\x1b`, `\x07`, `\n`, `\t`, `\\`, `\x7f`, `\u009b`, `\u202e`, `\uffff`, "ok"} {
		if !strings.Contains(got, want) {
			t.Errorf("EscapeControl missing %q in %q", want, got)
		}
	}
	if EscapeControl("日本語 テスト") != "日本語 テスト" {
		t.Errorf("printable Japanese was changed: %q", EscapeControl("日本語 テスト"))
	}
	if got := EscapeControl(string([]byte{'a', 0xff, 'b'})); got != `a\xffb` {
		t.Errorf("invalid UTF-8 byte = %q, want a\\xffb", got)
	}
}

func TestSanitizeJSONString(t *testing.T) {
	if got := SanitizeJSONString("plain 日本語 \t\n"); got != "plain 日本語 \t\n" {
		t.Errorf("safe string changed: %q", got)
	}
	if got := SanitizeJSONString("a\u009bb"); got != `a\u009bb` {
		t.Errorf("C1 sanitize = %q", got)
	}
	if got := SanitizeJSONString("x\u202ey"); got != `x\u202ey` {
		t.Errorf("bidi sanitize = %q", got)
	}
	if got := SanitizeJSONString(string([]byte{'a', 0xff})); got != `a\ufffd` {
		t.Errorf("invalid UTF-8 sanitize = %q", got)
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/SuzumeMCP/console-cli/internal/exitcode"
	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

func runArgs(t *testing.T, args []string, env map[string]string) (int, string, string) {
	t.Helper()
	return runWithStdin(t, args, "", env)
}

func runWithStdin(t *testing.T, args []string, stdin string, env map[string]string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	getenv := func(k string) string { return env[k] }
	code := run(args, strings.NewReader(stdin), &stdout, &stderr, getenv)
	return code, stdout.String(), stderr.String()
}

// withTerminal overrides terminal detection for the duration of a test.
func withTerminal(t *testing.T, terminal bool) {
	t.Helper()
	old := isTerminal
	isTerminal = func(io.Reader) bool { return terminal }
	t.Cleanup(func() { isTerminal = old })
}

func TestVersionHuman(t *testing.T) {
	code, out, errOut := runArgs(t, []string{"version"}, nil)
	if code != exitcode.OK {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	for _, want := range []string{
		"suzumectl " + version,
		"(commit " + commit + ")",
		"go: " + runtime.Version(),
		"os/arch: " + runtime.GOOS + "/" + runtime.GOARCH,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("version output missing %q:\n%s", want, out)
		}
	}
}

func TestVersionJSON(t *testing.T) {
	variants := [][]string{
		{"version", "--json"},
		{"--json", "version"},
		{"version", "--json=true"},
		{"--json=true", "version"},
	}
	for _, args := range variants {
		code, out, errOut := runArgs(t, args, nil)
		if code != exitcode.OK {
			t.Fatalf("%v: exit code = %d, stderr %q", args, code, errOut)
		}
		var info versionInfo
		if err := json.Unmarshal([]byte(out), &info); err != nil {
			t.Fatalf("%v: output is not valid JSON (%v): %q", args, err, out)
		}
		want := currentVersionInfo()
		if info != want {
			t.Errorf("%v: info = %+v, want %+v", args, info, want)
		}
		if info.Version != "dev" || info.Commit != "none" {
			t.Errorf("%v: version/commit = %q/%q, want dev/none", args, info.Version, info.Commit)
		}
		if info.GoVersion != runtime.Version() || info.OS != runtime.GOOS || info.Arch != runtime.GOARCH {
			t.Errorf("%v: runtime fields = %+v", args, info)
		}
	}
}

func TestVersionJSONFields(t *testing.T) {
	code, out, _ := runArgs(t, []string{"version", "--json"}, nil)
	if code != exitcode.OK {
		t.Fatalf("exit code = %d", code)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, key := range []string{"version", "commit", "go_version", "os", "arch"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("JSON missing key %q: %v", key, raw)
		}
	}
	if len(raw) != 5 {
		t.Errorf("JSON has %d keys, want 5: %v", len(raw), raw)
	}
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}, {"version", "--help"}} {
		code, out, errOut := runArgs(t, args, nil)
		if code != exitcode.OK {
			t.Fatalf("%v: exit code = %d, stderr %q", args, code, errOut)
		}
		if errOut != "" {
			t.Errorf("%v: stderr = %q, want empty", args, errOut)
		}
		for _, want := range []string{
			"Usage:",
			"suzumectl",
			"version",
			"help",
			"admin recover",
			"oauth code approve",
			"oauth code deny",
			"oauth dcr pending",
			"oauth dcr approve",
			"oauth dcr deny",
			"--socket",
			"--server",
			"--config",
			"--json",
			"--yes",
			"--principal",
			"--reason",
			"--acknowledge-redirect-host",
			ipc.DefaultSocketPath,
			"SUZUMECTL_SOCKET",
			"SUZUMECTL_SERVER",
			"SUZUMECTL_CONFIG",
			"Exit codes:",
			"0  success",
			"1  general failure",
			"2  invalid arguments or usage",
			"3  authentication or permission denied",
			"4  connection failed or console socket not found",
			"5  canceled",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: help output missing %q", args, want)
			}
		}
	}
}

func TestHelpUnknownTopic(t *testing.T) {
	code, _, errOut := runArgs(t, []string{"help", "bogus"}, nil)
	if code != exitcode.Usage {
		t.Fatalf("exit code = %d, want %d", code, exitcode.Usage)
	}
	if !strings.Contains(errOut, "unknown help topic") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestNoArguments(t *testing.T) {
	code, out, errOut := runArgs(t, nil, nil)
	if code != exitcode.Usage {
		t.Fatalf("exit code = %d, want %d", code, exitcode.Usage)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "Usage:") {
		t.Errorf("stderr should print usage: %q", errOut)
	}
}

func TestUnknownCommand(t *testing.T) {
	code, out, errOut := runArgs(t, []string{"frobnicate"}, nil)
	if code != exitcode.Usage {
		t.Fatalf("exit code = %d, want %d", code, exitcode.Usage)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "unknown command") || !strings.Contains(errOut, `"frobnicate"`) {
		t.Errorf("stderr = %q", errOut)
	}
	if !strings.Contains(errOut, "suzumectl help") {
		t.Errorf("stderr should hint at help: %q", errOut)
	}
}

func TestUnknownFlag(t *testing.T) {
	code, _, errOut := runArgs(t, []string{"--bogus"}, nil)
	if code != exitcode.Usage {
		t.Fatalf("exit code = %d, want %d", code, exitcode.Usage)
	}
	if !strings.Contains(errOut, "unknown flag") || !strings.Contains(errOut, "--bogus") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestFlagErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--socket"}, "requires a value"},
		{[]string{"--server"}, "requires a value"},
		{[]string{"--config"}, "requires a value"},
		{[]string{"--principal"}, "requires a value"},
		{[]string{"--reason"}, "requires a value"},
		{[]string{"--json=maybe"}, "invalid value"},
		{[]string{"--yes=maybe"}, "invalid value"},
		{[]string{"--acknowledge-redirect-host=maybe"}, "invalid value"},
		{[]string{"--help=yes"}, "does not take a value"},
		{[]string{"version", "extra"}, "version takes no arguments"},
	}
	for _, tc := range cases {
		code, _, errOut := runArgs(t, tc.args, nil)
		if code != exitcode.Usage {
			t.Errorf("%v: exit code = %d, want %d", tc.args, code, exitcode.Usage)
		}
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: stderr = %q, want substring %q", tc.args, errOut, tc.want)
		}
	}
}

func TestParseArgsDefaultsAndEnv(t *testing.T) {
	emptyEnv := func(string) string { return "" }
	opts, pos, err := parseArgs([]string{"version"}, emptyEnv)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if opts.socket != ipc.DefaultSocketPath {
		t.Errorf("default socket = %q, want %q", opts.socket, ipc.DefaultSocketPath)
	}
	if opts.server != "" || opts.config != "" || opts.json || opts.help {
		t.Errorf("defaults not zero: %+v", opts)
	}
	if len(pos) != 1 || pos[0] != "version" {
		t.Errorf("positional = %v", pos)
	}

	env := map[string]string{
		"SUZUMECTL_SOCKET": "/tmp/env.sock",
		"SUZUMECTL_SERVER": "https://suzumemcp.dttjp.com",
		"SUZUMECTL_CONFIG": "/etc/suzumectl.json",
	}
	getenv := func(k string) string { return env[k] }

	opts, pos, err = parseArgs([]string{"version"}, getenv)
	if err != nil {
		t.Fatalf("parseArgs env: %v", err)
	}
	if opts.socket != "/tmp/env.sock" || opts.server != "https://suzumemcp.dttjp.com" || opts.config != "/etc/suzumectl.json" {
		t.Errorf("env defaults not applied: %+v", opts)
	}
	if opts.json {
		t.Errorf("json should be false by default")
	}
	if len(pos) != 1 || pos[0] != "version" {
		t.Errorf("positional = %v", pos)
	}

	// Flags override env values.
	opts, pos, err = parseArgs([]string{
		"--socket", "/tmp/flag.sock",
		"--server=https://flag.example",
		"--config=/tmp/flag.json",
		"--json",
		"version",
	}, getenv)
	if err != nil {
		t.Fatalf("parseArgs flags: %v", err)
	}
	if opts.socket != "/tmp/flag.sock" || opts.server != "https://flag.example" || opts.config != "/tmp/flag.json" || !opts.json {
		t.Errorf("flag overrides not applied: %+v", opts)
	}
	if len(pos) != 1 || pos[0] != "version" {
		t.Errorf("positional = %v", pos)
	}
}

func TestParseArgsOrderAndTerminator(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	// Flags may follow the subcommand.
	opts, pos, err := parseArgs([]string{"version", "--json", "--socket", "/tmp/after.sock"}, emptyEnv)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if !opts.json || opts.socket != "/tmp/after.sock" {
		t.Errorf("opts = %+v", opts)
	}
	if len(pos) != 1 || pos[0] != "version" {
		t.Errorf("positional = %v", pos)
	}

	// Single-dash long flags are accepted too.
	opts, _, err = parseArgs([]string{"-json", "-socket=/tmp/s.sock", "version"}, emptyEnv)
	if err != nil {
		t.Fatalf("parseArgs single dash: %v", err)
	}
	if !opts.json || opts.socket != "/tmp/s.sock" {
		t.Errorf("opts = %+v", opts)
	}

	// "--" ends flag parsing: following tokens are positional.
	opts, pos, err = parseArgs([]string{"version", "--", "--json"}, emptyEnv)
	if err != nil {
		t.Fatalf("parseArgs --: %v", err)
	}
	if opts.json {
		t.Errorf("--json after -- should not set the flag")
	}
	if len(pos) != 2 || pos[0] != "version" || pos[1] != "--json" {
		t.Errorf("positional = %v", pos)
	}
	code, _, errOut := runArgs(t, []string{"version", "--", "--json"}, nil)
	if code != exitcode.Usage {
		t.Errorf("exit code after -- = %d, want %d", code, exitcode.Usage)
	}
	if !strings.Contains(errOut, "version takes no arguments") {
		t.Errorf("stderr = %q", errOut)
	}

	// A lone "-" is positional, not a flag.
	_, pos, err = parseArgs([]string{"-"}, emptyEnv)
	if err != nil || len(pos) != 1 || pos[0] != "-" {
		t.Errorf("lone dash: pos=%v err=%v", pos, err)
	}
}

func TestExitCodeForError(t *testing.T) {
	retry := false
	authErr := &ipc.ServerError{StatusCode: 403, Code: "EPERM", HTTPStatus: 403, Retryable: &retry}
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, exitcode.OK},
		{"generic", stderrors.New("boom"), exitcode.Failure},
		{"usage", usagef("bad flag"), exitcode.Usage},
		{"wrapped usage", fmt.Errorf("outer: %w", usagef("bad")), exitcode.Usage},
		{"server auth 403", authErr, exitcode.Auth},
		{"server auth 401", &ipc.ServerError{StatusCode: 401}, exitcode.Auth},
		{"server other", &ipc.ServerError{StatusCode: 412, Code: "SV_REQ402"}, exitcode.Failure},
		{"unavailable", &ipc.TransportError{Path: "/tmp/x.sock", Op: "dial", Err: io.EOF}, exitcode.Unavailable},
		{"deadline", context.DeadlineExceeded, exitcode.Unavailable},
		{"canceled", context.Canceled, exitcode.Canceled},
		{"invalid socket path", fmt.Errorf("%w: empty", ipc.ErrInvalidSocketPath), exitcode.Usage},
		{"invalid request path", fmt.Errorf("%w: relative", ipc.ErrInvalidRequestPath), exitcode.Usage},
		{"too large", fmt.Errorf("%w: limit", ipc.ErrResponseTooLarge), exitcode.Failure},
		{"unsupported platform", ipc.ErrUnsupportedPlatform, exitcode.Failure},
		{"canceled error", &canceledError{msg: "canceled"}, exitcode.Canceled},
		{"wrapped canceled error", fmt.Errorf("outer: %w", &canceledError{msg: "canceled"}), exitcode.Canceled},
	}
	for _, tc := range cases {
		if got := exitCodeOfError(tc.err); got != tc.want {
			t.Errorf("%s: exitCodeOfError(%v) = %d, want %d", tc.name, tc.err, got, tc.want)
		}
	}
}

func TestVersionWritesBuildVars(t *testing.T) {
	oldVersion, oldCommit := version, commit
	t.Cleanup(func() { version, commit = oldVersion, oldCommit })
	version, commit = "1.2.3-dev.4", "abc1234"

	code, out, _ := runArgs(t, []string{"version", "--json"}, nil)
	if code != exitcode.OK {
		t.Fatalf("exit code = %d", code)
	}
	var info versionInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatalf("json: %v", err)
	}
	if info.Version != "1.2.3-dev.4" || info.Commit != "abc1234" {
		t.Errorf("version/commit = %q/%q", info.Version, info.Commit)
	}

	code, out, _ = runArgs(t, []string{"version"}, nil)
	if code != exitcode.OK || !strings.Contains(out, "suzumectl 1.2.3-dev.4 (commit abc1234)") {
		t.Errorf("human output = %q (code %d)", out, code)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, stderrors.New("write failed") }

func TestVersionWriteFailure(t *testing.T) {
	var stderr bytes.Buffer
	code := run([]string{"version"}, strings.NewReader(""), failingWriter{}, &stderr, func(string) string { return "" })
	if code != exitcode.Failure {
		t.Errorf("exit code = %d, want %d", code, exitcode.Failure)
	}
	if !strings.Contains(stderr.String(), "write failed") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestParseArgsPR2Flags(t *testing.T) {
	emptyEnv := func(string) string { return "" }
	opts, pos, err := parseArgs([]string{
		"--yes", "--principal", "prn-1", "--reason=user requested", "--acknowledge-redirect-host",
		"oauth", "code", "approve", "12345678",
	}, emptyEnv)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	if !opts.yes || opts.principal != "prn-1" || opts.reason != "user requested" || !opts.acknowledgeRedirectHost {
		t.Errorf("opts = %+v", opts)
	}
	if len(pos) != 4 || pos[0] != "oauth" || pos[3] != "12345678" {
		t.Errorf("positional = %v", pos)
	}

	// The new flags work after the subcommand and accept explicit booleans.
	opts, pos, err = parseArgs([]string{
		"oauth", "code", "deny", "12345678", "--yes=true", "-principal=prn-2", "--acknowledge-redirect-host=false",
	}, emptyEnv)
	if err != nil {
		t.Fatalf("parseArgs after subcommand: %v", err)
	}
	if !opts.yes || opts.principal != "prn-2" || opts.acknowledgeRedirectHost {
		t.Errorf("opts = %+v", opts)
	}
	if len(pos) != 4 {
		t.Errorf("positional = %v", pos)
	}

	// Defaults stay zero.
	opts, _, err = parseArgs([]string{"version"}, emptyEnv)
	if err != nil {
		t.Fatalf("parseArgs defaults: %v", err)
	}
	if opts.yes || opts.principal != "" || opts.reason != "" || opts.acknowledgeRedirectHost {
		t.Errorf("PR-2 flag defaults not zero: %+v", opts)
	}
}

func TestCommandUsageErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"admin"}, "admin requires a subcommand"},
		{[]string{"admin", "bogus"}, "unknown admin subcommand"},
		{[]string{"admin", "recover", "a", "b"}, "at most one positional principal id"},
		{[]string{"admin", "recover"}, "principal id is required"},
		{[]string{"admin", "recover", "--principal", "p1", "p1"}, "pass only one"},
		{[]string{"admin", "recover", "--principal", "p1", "--reason", "r"}, "--reason is not valid"},
		{[]string{"admin", "recover", "--principal", "p1", "--acknowledge-redirect-host"}, "--acknowledge-redirect-host is not valid"},
		{[]string{"oauth"}, "oauth requires a subcommand"},
		{[]string{"oauth", "bogus"}, "unknown oauth subcommand"},
		{[]string{"oauth", "code"}, "oauth code requires an action"},
		{[]string{"oauth", "code", "bogus"}, "unknown oauth code action"},
		{[]string{"oauth", "code", "approve"}, "requires exactly one 8-digit code"},
		{[]string{"oauth", "code", "approve", "12345678", "12345678"}, "requires exactly one 8-digit code"},
		{[]string{"oauth", "code", "deny", "12345678", "--acknowledge-redirect-host"}, "--acknowledge-redirect-host is not valid"},
		{[]string{"oauth", "dcr"}, "oauth dcr requires an action"},
		{[]string{"oauth", "dcr", "bogus"}, "unknown oauth dcr action"},
		{[]string{"oauth", "dcr", "pending", "extra"}, "oauth dcr pending takes no arguments"},
		{[]string{"oauth", "dcr", "pending", "--yes"}, "--yes is not valid"},
		{[]string{"oauth", "dcr", "pending", "--reason", "x"}, "--reason is not valid"},
		{[]string{"oauth", "dcr", "approve"}, "requires exactly one client_id"},
		{[]string{"oauth", "dcr", "approve", "a", "b"}, "requires exactly one client_id"},
		{[]string{"oauth", "dcr", "approve", "c1", "--reason", "x"}, "--reason is not valid"},
		{[]string{"oauth", "dcr", "deny"}, "requires exactly one client_id"},
		{[]string{"oauth", "dcr", "deny", "c1", "--principal", "p1"}, "--principal is not valid"},
		{[]string{"oauth", "dcr", "deny", "c1", "--acknowledge-redirect-host"}, "--acknowledge-redirect-host is not valid"},
	}
	for _, tc := range cases {
		code, out, errOut := runArgs(t, tc.args, nil)
		if code != exitcode.Usage {
			t.Errorf("%v: exit code = %d, want %d (stderr %q)", tc.args, code, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("%v: stdout = %q, want empty", tc.args, out)
		}
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: stderr = %q, want substring %q", tc.args, errOut, tc.want)
		}
	}
}

func TestOAuthCodeValidation(t *testing.T) {
	bad := []string{
		"", "1234567", "123456789", "1234567a", "1234-678", "1234 678",
		"1234567\n", "1234\x1b5678", "12345678 ", "1234567\t",
		"\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18", // full-width digits
		"\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668", // Arabic-Indic digits
	}
	for _, code := range bad {
		args := []string{"oauth", "code", "approve", code, "--yes"}
		exit, out, errOut := runArgs(t, args, nil)
		if exit != exitcode.Usage {
			t.Errorf("code %q: exit = %d, want %d (stderr %q)", code, exit, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("code %q: stdout = %q, want empty", code, out)
		}
		if !strings.Contains(errOut, "8 digits") {
			t.Errorf("code %q: stderr = %q", code, errOut)
		}
		if code != "" && strings.Contains(errOut, code) {
			t.Errorf("code %q: stderr echoed the code: %q", code, errOut)
		}
		if strings.ContainsAny(errOut, "\x1b\t") {
			t.Errorf("code %q: stderr contains raw control characters: %q", code, errOut)
		}
	}
}

func TestDCRClientIDValidation(t *testing.T) {
	bad := []string{
		"", "a/b", "a\\b", "..", "a..b", "bad\x1bclient", "bad\x7fclient",
		"bad\nclient", strings.Repeat("x", 257),
	}
	for _, id := range bad {
		args := []string{"oauth", "dcr", "approve", id, "--yes"}
		exit, out, errOut := runArgs(t, args, nil)
		if exit != exitcode.Usage {
			t.Errorf("client_id %q: exit = %d, want %d (stderr %q)", id, exit, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("client_id %q: stdout = %q, want empty", id, out)
		}
		if strings.ContainsAny(errOut, "\x1b\x7f\t") {
			t.Errorf("client_id %q: stderr contains raw control characters: %q", id, errOut)
		}
		if id != "" && id != ".." && id != "a..b" && !strings.Contains(id, "x") && strings.Contains(errOut, id) {
			t.Errorf("client_id %q: stderr echoed the client_id: %q", id, errOut)
		}
	}
}

func TestReasonValidation(t *testing.T) {
	long := strings.Repeat("r", 1001)
	cases := []struct {
		reason string
		want   string
	}{
		{long, "reason is too long"},
		{"bad\nreason", "control character"},
		{"bad\x1breason", "control character"},
		{"bad\x7freason", "control character"},
	}
	for _, tc := range cases {
		args := []string{"oauth", "dcr", "deny", "client-1", "--yes", "--reason", tc.reason}
		exit, _, errOut := runArgs(t, args, nil)
		if exit != exitcode.Usage {
			t.Errorf("reason %q: exit = %d, want %d (stderr %q)", tc.reason, exit, exitcode.Usage, errOut)
		}
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("reason %q: stderr = %q, want substring %q", tc.reason, errOut, tc.want)
		}
	}
}

func TestNonInteractiveConfirmationRefused(t *testing.T) {
	// No --yes and stdin is not a terminal: fail closed (exit 2) before any
	// socket connection is attempted.
	commands := [][]string{
		{"admin", "recover", "--principal", "prn-1"},
		{"oauth", "code", "approve", "12345678"},
		{"oauth", "code", "deny", "12345678"},
		{"oauth", "dcr", "approve", "client-1"},
		{"oauth", "dcr", "deny", "client-1"},
	}
	for _, args := range commands {
		code, out, errOut := runWithStdin(t, args, "yes\n", nil)
		if code != exitcode.Usage {
			t.Errorf("%v: exit = %d, want %d (stderr %q)", args, code, exitcode.Usage, errOut)
		}
		if out != "" {
			t.Errorf("%v: stdout = %q, want empty", args, out)
		}
		if !strings.Contains(errOut, "confirmation required") || !strings.Contains(errOut, "--yes") {
			t.Errorf("%v: stderr = %q", args, errOut)
		}
	}
}

func TestEscapeControl(t *testing.T) {
	in := "ok\x1b[31mred\x07\n\t\\\x7f\u009b\u202e\uffff"
	got := escapeControl(in)
	for _, raw := range []string{"\x1b", "\x07", "\x7f", "\u009b", "\u202e", "\uffff"} {
		if strings.Contains(got, raw) {
			t.Errorf("escapeControl left raw %q in %q", raw, got)
		}
	}
	for _, want := range []string{`\x1b`, `\x07`, `\n`, `\t`, `\\`, `\x7f`, `\u009b`, `\u202e`, `\uffff`, "ok"} {
		if !strings.Contains(got, want) {
			t.Errorf("escapeControl missing %q in %q", want, got)
		}
	}
	if escapeControl("日本語 テスト") != "日本語 テスト" {
		t.Errorf("printable Japanese was changed: %q", escapeControl("日本語 テスト"))
	}
}

func TestFormatRemaining(t *testing.T) {
	cases := []struct {
		sec  int64
		want string
	}{
		{0, "expired"},
		{-5, "expired"},
		{45, "45s"},
		{90, "1m30s"},
		{3600, "1h00m"},
		{86399, "23h59m"},
	}
	for _, tc := range cases {
		if got := formatRemaining(tc.sec); got != tc.want {
			t.Errorf("formatRemaining(%d) = %q, want %q", tc.sec, got, tc.want)
		}
	}
}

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
	var stdout, stderr bytes.Buffer
	getenv := func(k string) string { return env[k] }
	code := run(args, &stdout, &stderr, getenv)
	return code, stdout.String(), stderr.String()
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
			"--socket",
			"--server",
			"--config",
			"--json",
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
		{[]string{"--json=maybe"}, "invalid value"},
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
	code := run([]string{"version"}, failingWriter{}, &stderr, func(string) string { return "" })
	if code != exitcode.Failure {
		t.Errorf("exit code = %d, want %d", code, exitcode.Failure)
	}
	if !strings.Contains(stderr.String(), "write failed") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

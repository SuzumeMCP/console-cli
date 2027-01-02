package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SuzumeMCP/console-cli/internal/exitcode"
)

func TestShellSingleQuote(t *testing.T) {
	cases := []struct{ in, want string }{
		{"abc", "'abc'"},
		{"", "''"},
		{"a b", "'a b'"},
		{"a'b", `'a'\''b'`},
		{"'", `''\'''`},
		{"$(id); rm -rf / `id`", "'$(id); rm -rf / `id`'"},
		{"--reason", "'--reason'"},
		{"日本語", "'日本語'"},
	}
	for _, tc := range cases {
		if got := shellSingleQuote(tc.in); got != tc.want {
			t.Errorf("shellSingleQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// A single quote character is quoted as the 4-character sequence '\''.
	if got := shellSingleQuote("'"); got != `''\'''` {
		t.Errorf("shellSingleQuote(\"'\") = %q, want %q", got, `''\'''`)
	}
}

func TestBuildSSHArgs(t *testing.T) {
	// Default: no port, no identity, "--" before the destination.
	argv, cmd := buildSSHArgs("alice@example.com", 0, "", "suzumectl", []string{"version"})
	want := []string{"--", "alice@example.com", "'suzumectl' 'version'"}
	if strings.Join(argv, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("argv = %q, want %q", argv, want)
	}
	if cmd != "'suzumectl' 'version'" {
		t.Errorf("remote command = %q", cmd)
	}

	argv, cmd = buildSSHArgs("bob@host1", 2222, "/home/bob/.ssh/id_ed25519", "/usr/local/bin/suzumectl",
		[]string{"admin", "recover", "pr_1", "--yes"})
	want = []string{
		"-p", "2222", "-i", "/home/bob/.ssh/id_ed25519", "--", "bob@host1",
		"'/usr/local/bin/suzumectl' 'admin' 'recover' 'pr_1' '--yes'",
	}
	if strings.Join(argv, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("argv = %q, want %q", argv, want)
	}
	if cmd != "'/usr/local/bin/suzumectl' 'admin' 'recover' 'pr_1' '--yes'" {
		t.Errorf("remote command = %q", cmd)
	}

	// OpenSSH security options are never injected.
	joined := strings.Join(argv, " ")
	for _, forbidden := range []string{"StrictHostKeyChecking", "BatchMode", "ProxyCommand", "UserKnownHostsFile", "sh -c", "/bin/sh"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("ssh argv must not contain %q: %q", forbidden, joined)
		}
	}

	// Metacharacter arguments stay inside individual single-quoted words.
	_, cmd = buildSSHArgs("u@h", 0, "", "suzumectl",
		[]string{"oauth", "code", "deny", "12345678", "--reason", "it's; rm -rf / $HOME `id`"})
	wantCmd := "'suzumectl' 'oauth' 'code' 'deny' '12345678' '--reason' 'it'\\''s; rm -rf / $HOME `id`'"
	if cmd != wantCmd {
		t.Errorf("remote command = %q, want %q", cmd, wantCmd)
	}
}

func TestValidateSSHDestination(t *testing.T) {
	valid := []string{
		"alice@example.com", "root@host", "u-1@10.0.0.5", "user@[::1]",
		"first.last@node_1", "a@host:2222",
	}
	for _, dest := range valid {
		if err := validateSSHDestination(dest); err != nil {
			t.Errorf("validateSSHDestination(%q) = %v, want nil", dest, err)
		}
	}
	invalid := []string{
		"", "-V", "-oProxyCommand=id@host", "--version@host", "alice", "@host", "alice@",
		"a@b@c", "user@-host", "u ser@host", "user@ho st", "user@host\n", "user@host\x00",
		"user@host;id", "user@host$(id)", "user@host'x", `user@host"x`, "user@host|x",
		strings.Repeat("a", 600) + "@host",
	}
	for _, dest := range invalid {
		if err := validateSSHDestination(dest); err == nil {
			t.Errorf("validateSSHDestination(%q) = nil, want error", dest)
		}
	}
}

func TestValidateSSHPort(t *testing.T) {
	for raw, want := range map[string]int{"": 0, "1": 1, "22": 22, "65535": 65535} {
		got, err := validateSSHPort(raw)
		if err != nil || got != want {
			t.Errorf("validateSSHPort(%q) = %d, %v; want %d, nil", raw, got, err, want)
		}
	}
	for _, raw := range []string{"0", "65536", "99999", "-1", "+22", " 22", "22 ", "abc", "22a", "22\n", "0000001"} {
		if _, err := validateSSHPort(raw); err == nil {
			t.Errorf("validateSSHPort(%q) = nil error, want rejection", raw)
		}
	}
}

func TestValidateSSHIdentity(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "id_ed25519")
	// Contents are never read, so arbitrary bytes are accepted.
	if err := os.WriteFile(file, []byte("not a key, do not parse"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := validateSSHIdentity(""); err != nil {
		t.Errorf("empty identity = %v, want nil", err)
	}
	if err := validateSSHIdentity(file); err != nil {
		t.Errorf("existing file identity = %v, want nil", err)
	}
	if err := validateSSHIdentity(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing identity = %v, want not found", err)
	}
	if err := validateSSHIdentity(dir); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("directory identity = %v, want directory error", err)
	}
	if err := validateSSHIdentity("/tmp/bad\npath"); err == nil || !strings.Contains(err.Error(), "control character") {
		t.Errorf("control char identity = %v", err)
	}
}

func TestValidateSSHRemoteCommandWhitelist(t *testing.T) {
	allowed := [][]string{
		{"version"},
		{"version", "--json"},
		{"admin", "recover"},
		{"admin", "recover", "pr_1", "--yes"},
		{"oauth", "code", "approve", "12345678", "--yes", "--acknowledge-redirect-host"},
		{"oauth", "code", "deny", "12345678", "--reason", "no thanks"},
		{"oauth", "dcr", "pending"},
		{"oauth", "dcr", "approve", "client_1", "--yes"},
		{"oauth", "dcr", "deny", "client_1", "--reason", "x"},
	}
	for _, args := range allowed {
		if err := validateSSHRemoteCommand(args); err != nil {
			t.Errorf("validateSSHRemoteCommand(%q) = %v, want nil", args, err)
		}
	}
	rejected := [][]string{
		{},
		{"admin"},
		{"admin", "recover2"},
		{"admin", "status"},
		{"oauth", "code"},
		{"oauth", "code", "lookup"},
		{"meta"},
		{"overview"},
		{"nodes", "list"},
		{"key", "generate"},
		{"credentials", "list"},
		{"activity", "list"},
		{"sh", "-c", "id"},
		{"/bin/sh"},
		{"version", "extra\nid"},
		{"version", "bad\x1b[31m"},
		{"admin", "recover", "pr_1\nrm -rf /"},
		{"admin", "recover", "bad\x00arg"},
		{"admin", "recover", strings.Repeat("a", 4097)},
		append([]string{"version"}, make([]string, 65)...),
	}
	for _, args := range rejected {
		if err := validateSSHRemoteCommand(args); err == nil {
			t.Errorf("validateSSHRemoteCommand(%q) = nil, want rejection", args)
		}
	}
	for _, bin := range []string{"", "-suzumectl", "su zumectl", "bad\x00bin", strings.Repeat("a", 1025)} {
		if err := validateSSHRemoteBin(bin); err == nil {
			t.Errorf("validateSSHRemoteBin(%q) = nil, want rejection", bin)
		}
	}
	for _, bin := range []string{"suzumectl", "/usr/local/bin/suzumectl", "/opt/suzume/bin/suzumectl"} {
		if err := validateSSHRemoteBin(bin); err != nil {
			t.Errorf("validateSSHRemoteBin(%q) = %v, want nil", bin, err)
		}
	}
}

type capturedSSH struct {
	called bool
	path   string
	args   []string
}

func withFakeSSH(t *testing.T, path string, lookErr error, runErr error, out string) *capturedSSH {
	t.Helper()
	cap := &capturedSSH{}
	oldLook, oldRun := sshLookPath, runSSHProcess
	sshLookPath = func(name string) (string, error) {
		cap.called = true
		if name != "ssh" {
			t.Errorf("LookPath called with %q, want \"ssh\"", name)
		}
		return path, lookErr
	}
	runSSHProcess = func(ctx context.Context, p string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
		cap.path = p
		cap.args = append([]string(nil), args...)
		if out != "" {
			_, _ = io.WriteString(stdout, out)
		}
		return runErr
	}
	t.Cleanup(func() { sshLookPath, runSSHProcess = oldLook, oldRun })
	return cap
}

func TestCLISSNRunCapturesArgv(t *testing.T) {
	idDir := t.TempDir()
	idFile := filepath.Join(idDir, "id_ed25519")
	if err := os.WriteFile(idFile, []byte("fake"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cap := withFakeSSH(t, "/usr/bin/ssh", nil, nil, "remote-output\n")
	code, out, errOut := runArgs(t, []string{
		"ssh", "alice@example.com", "--port", "2222", "--identity", idFile,
		"--remote-bin", "/opt/suzumectl", "--",
		"oauth", "code", "approve", "12345678", "--yes",
	}, nil)
	if code != exitcode.OK || errOut != "" {
		t.Fatalf("ssh exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if out != "remote-output\n" {
		t.Errorf("stdout = %q, want remote output passthrough", out)
	}
	if cap.path != "/usr/bin/ssh" {
		t.Errorf("ssh path = %q", cap.path)
	}
	want := []string{
		"-p", "2222", "-i", idFile, "--", "alice@example.com",
		"'/opt/suzumectl' 'oauth' 'code' 'approve' '12345678' '--yes'",
	}
	if strings.Join(cap.args, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("ssh args = %q, want %q", cap.args, want)
	}
}

func TestCLISSNRejectsUnsafeInput(t *testing.T) {
	dir := t.TempDir()
	idFile := filepath.Join(dir, "id")
	if err := os.WriteFile(idFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"dash destination", []string{"ssh", "-oProxyCommand=id@host", "version"}, "unknown flag"},
		{"dash V destination", []string{"ssh", "-V", "version"}, "unknown flag"},
		{"dash via --", []string{"ssh", "--", "-oProxyCommand=id@host", "version"}, "must not start with '-'"},
		{"bad port zero", []string{"ssh", "alice@example.com", "--port", "0", "version"}, "invalid --port"},
		{"bad port high", []string{"ssh", "alice@example.com", "--port", "65536", "version"}, "invalid --port"},
		{"bad port text", []string{"ssh", "alice@example.com", "--port", "abc", "version"}, "invalid --port"},
		{"bad port negative", []string{"ssh", "alice@example.com", "--port", "-1", "version"}, "invalid --port"},
		{"missing identity", []string{"ssh", "alice@example.com", "--identity", filepath.Join(dir, "nope"), "version"}, "not found"},
		{"identity directory", []string{"ssh", "alice@example.com", "--identity", dir, "version"}, "directory"},
		{"remote not whitelisted", []string{"ssh", "alice@example.com", "--", "rm", "-rf", "/"}, "not allowed"},
		{"remote admin sub", []string{"ssh", "alice@example.com", "--", "admin", "status"}, "not allowed"},
		{"remote meta", []string{"ssh", "alice@example.com", "--", "meta"}, "not allowed"},
		{"remote credentials", []string{"ssh", "alice@example.com", "--", "credentials", "list"}, "not allowed"},
		{"control char arg", []string{"ssh", "alice@example.com", "--", "version", "ok\nevil"}, "control character"},
		{"no remote args", []string{"ssh", "alice@example.com"}, "requires <user@host> and remote arguments"},
		{"empty remote args after dashdash", []string{"ssh", "alice@example.com", "--"}, "requires <user@host> and remote arguments"},
		{"remote flag without dashdash", []string{"ssh", "alice@example.com", "admin", "recover", "--yes"}, "--yes is not valid for 'ssh'"},
		{"key flag not valid", []string{"ssh", "alice@example.com", "version", "--key", "laptop"}, "--key is not valid for 'ssh'"},
		{"empty destination", []string{"ssh", "", "version"}, "destination <user@host> is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cap := withFakeSSH(t, "/usr/bin/ssh", nil, nil, "")
			code, out, errOut := runArgs(t, tc.args, nil)
			if code != exitcode.Usage {
				t.Errorf("exit = %d, want %d (stderr %q)", code, exitcode.Usage, errOut)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Errorf("stderr = %q, want substring %q", errOut, tc.want)
			}
			if cap.called || cap.path != "" || len(cap.args) != 0 {
				t.Errorf("ssh binary was invoked for rejected input: path=%q args=%q", cap.path, cap.args)
			}
		})
	}
}

func TestCLISSNLookPathFailureExit4(t *testing.T) {
	cap := withFakeSSH(t, "", exec.ErrNotFound, nil, "")
	_ = cap
	code, out, errOut := runArgs(t, []string{"ssh", "alice@example.com", "version"}, nil)
	if code != exitcode.Unavailable {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, exitcode.Unavailable, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "ssh executable not found in PATH") {
		t.Errorf("stderr = %q", errOut)
	}

	// --json renders the 5-field envelope and keeps exit code 4.
	code, out, errOut = runArgs(t, []string{"--json", "ssh", "alice@example.com", "version"}, nil)
	if code != exitcode.Unavailable || out != "" {
		t.Fatalf("--json exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertJSONEnvelope(t, errOut, 0, "")
	if !strings.Contains(errOut, "ssh executable not found in PATH") {
		t.Errorf("--json detail = %q", errOut)
	}
}

func TestCLISSNRemoteProcessFailure(t *testing.T) {
	cap := withFakeSSH(t, "/usr/bin/ssh", nil, errors.New("exit status 255"), "")
	_ = cap
	code, out, errOut := runArgs(t, []string{"ssh", "alice@example.com", "version"}, nil)
	if code != exitcode.Failure || out != "" {
		t.Fatalf("remote failure exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "ssh failed") {
		t.Errorf("stderr = %q", errOut)
	}
}

//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SuzumeMCP/console-cli/internal/exitcode"
)

// TestCLISSNExecutesSSHBinaryDirectlyWithoutShell runs the default runner
// against a fake `ssh` executable and checks that our local machine passed the
// exact argv array (no local shell expansion of metacharacters) and wired
// stdin/stdout through.
func TestCLISSNExecutesSSHBinaryDirectlyWithoutShell(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "ssh")
	const body = "#!/bin/sh\nIFS= read -r line || true\nprintf 'stdin=%s\\n' \"$line\"\nfor a in \"$@\"; do printf 'arg=%s\\n' \"$a\"; done\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatalf("WriteFile fake ssh: %v", err)
	}
	idFile := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(idFile, []byte("fake"), 0o600); err != nil {
		t.Fatalf("WriteFile identity: %v", err)
	}
	oldLook := sshLookPath
	sshLookPath = func(name string) (string, error) {
		if name != "ssh" {
			t.Errorf("LookPath(%q), want ssh", name)
		}
		return script, nil
	}
	t.Cleanup(func() { sshLookPath = oldLook })

	code, out, errOut := runWithStdin(t, []string{
		"ssh", "alice@example.com", "--port", "2222", "--identity", idFile, "--",
		"oauth", "code", "deny", "12345678", "--reason", "it's; rm -rf / $HOME",
	}, "hello-stdin\n", nil)
	if code != exitcode.OK {
		t.Fatalf("ssh exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 1+7 {
		t.Fatalf("fake ssh printed %d lines, want 8 (stdin + 7 argv): %q", len(lines), out)
	}
	if lines[0] != "stdin=hello-stdin" {
		t.Errorf("stdin line = %q", lines[0])
	}
	wantArgs := []string{
		"-p", "2222", "-i", idFile, "--", "alice@example.com",
		"'suzumectl' 'oauth' 'code' 'deny' '12345678' '--reason' 'it'\\''s; rm -rf / $HOME'",
	}
	for i, want := range wantArgs {
		if got := lines[i+1]; got != "arg="+want {
			t.Errorf("argv[%d] = %q, want %q", i, got, "arg="+want)
		}
	}
}

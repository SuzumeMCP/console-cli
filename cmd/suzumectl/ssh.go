package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

// SSH remote management wrapper (`suzumectl ssh`).
//
// This machine never runs a local shell: the OpenSSH ssh binary is resolved
// with exec.LookPath and started with exec.CommandContext and a fixed argv
// array. Every remote argument is validated against a strict whitelist of
// local suzumectl management commands and passed to the remote login shell as
// an individually single-quoted word. OpenSSH options such as
// StrictHostKeyChecking and BatchMode are never injected: the user's ssh
// configuration is respected.
const (
	sshDefaultRemoteBin = "suzumectl"
	sshMaxDestBytes     = 512
	sshMaxRemoteBin     = 1024
	sshMaxRemoteArgs    = 64
	sshMaxArgBytes      = 4096
)

// sshRemoteWhitelist is the strict list of remote command prefixes that
// `suzumectl ssh` may execute. Anything else (for example `key generate`,
// `overview`, `meta` or an arbitrary shell command) is rejected locally.
var sshRemoteWhitelist = [][]string{
	{"version"},
	{"admin", "recover"},
	{"oauth", "code", "approve"},
	{"oauth", "code", "deny"},
	{"oauth", "dcr", "pending"},
	{"oauth", "dcr", "approve"},
	{"oauth", "dcr", "deny"},
}

// sshUnavailableError marks a missing ssh executable. It matches
// ipc.ErrUnavailable so suzumectl exits with code 4 (connection failed /
// required local tool unavailable).
type sshUnavailableError struct {
	msg string
	err error
}

func (e *sshUnavailableError) Error() string {
	if e.err != nil {
		return e.msg + ": " + e.err.Error()
	}
	return e.msg
}

func (e *sshUnavailableError) Unwrap() error { return e.err }

func (e *sshUnavailableError) Is(target error) bool { return target == ipc.ErrUnavailable }

// sshProcessRunner runs the resolved ssh binary. It is a variable so tests can
// capture the exact executable path and argv without starting ssh.
type sshProcessRunner func(ctx context.Context, path string, args []string, stdin io.Reader, stdout, stderr io.Writer) error

var (
	// sshLookPath resolves "ssh" on PATH (exec.LookPath in production).
	sshLookPath = exec.LookPath
	// runSSHProcess executes ssh directly (never through a shell).
	runSSHProcess sshProcessRunner = defaultRunSSHProcess
)

func defaultRunSSHProcess(ctx context.Context, path string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

// hasSSHForbiddenRunes reports invalid UTF-8 or control characters (C0, DEL,
// C1) in s.
func hasSSHForbiddenRunes(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isASCIIAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func isSSHUserRune(r rune) bool {
	return isASCIIAlnum(r) || r == '.' || r == '_' || r == '-'
}

func isSSHHostRune(r rune) bool {
	return isASCIIAlnum(r) || r == '.' || r == '-' || r == '_' || r == ':' || r == '[' || r == ']' || r == '%'
}

// validateSSHDestination enforces <user@host>, rejects option injection
// (destinations starting with '-'), whitespace, control characters and
// anything outside a conservative user/host character set for SSH
// destinations.
func validateSSHDestination(dest string) error {
	if dest == "" {
		return usagef("ssh destination <user@host> is required")
	}
	if len(dest) > sshMaxDestBytes {
		return usagef("ssh destination is too long (max %d bytes)", sshMaxDestBytes)
	}
	if strings.HasPrefix(dest, "-") {
		return usagef("ssh destination must not start with '-': option injection is rejected")
	}
	if hasSSHForbiddenRunes(dest) || strings.ContainsAny(dest, " \t") {
		return usagef("ssh destination contains a forbidden character (whitespace and control characters are not allowed)")
	}
	at := strings.IndexByte(dest, '@')
	if at <= 0 || at != strings.LastIndexByte(dest, '@') || at == len(dest)-1 {
		return usagef("ssh destination must be <user@host>")
	}
	user, host := dest[:at], dest[at+1:]
	if strings.HasPrefix(host, "-") {
		return usagef("ssh host must not start with '-'")
	}
	for _, r := range user {
		if !isSSHUserRune(r) {
			return usagef("ssh user contains a forbidden character")
		}
	}
	for _, r := range host {
		if !isSSHHostRune(r) {
			return usagef("ssh host contains a forbidden character")
		}
	}
	return nil
}

// validateSSHPort accepts only an empty value (unset) or a decimal integer in
// 1..65535.
func validateSSHPort(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	if len(raw) > 5 {
		return 0, usagef("invalid --port: must be an integer 1..65535")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, usagef("invalid --port: must be an integer 1..65535")
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, usagef("invalid --port: must be an integer 1..65535")
	}
	return n, nil
}

// validateSSHIdentity checks that an explicit --identity file exists and is a
// regular file (or symlink to one). Its contents are never read.
func validateSSHIdentity(path string) error {
	if path == "" {
		return nil
	}
	if len(path) > 4096 {
		return usagef("--identity path is too long")
	}
	if hasSSHForbiddenRunes(path) {
		return usagef("--identity path contains a control character")
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return usagef("ssh identity file not found: %s", escapeControl(path))
		}
		return usagef("ssh identity file cannot be accessed: %s", escapeControl(path))
	}
	if info.IsDir() {
		return usagef("ssh identity must be a file, not a directory: %s", escapeControl(path))
	}
	return nil
}

// validateSSHRemoteBin checks the remote suzumectl path/name. It is quoted
// for the remote shell like every other remote word.
func validateSSHRemoteBin(bin string) error {
	if bin == "" {
		return usagef("--remote-bin must not be empty")
	}
	if len(bin) > sshMaxRemoteBin {
		return usagef("--remote-bin is too long (max %d bytes)", sshMaxRemoteBin)
	}
	if hasSSHForbiddenRunes(bin) || strings.ContainsAny(bin, " \t") {
		return usagef("--remote-bin contains a forbidden character (whitespace and control characters are not allowed)")
	}
	if bin[0] == '-' {
		return usagef("--remote-bin must not start with '-'")
	}
	return nil
}

// sshRemoteWhitelisted reports whether args starts with one of the allowed
// remote command prefixes.
func sshRemoteWhitelisted(args []string) bool {
	for _, prefix := range sshRemoteWhitelist {
		if len(args) < len(prefix) {
			continue
		}
		match := true
		for i := range prefix {
			if args[i] != prefix[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// validateSSHRemoteCommand enforces the whitelist, bounds and control
// character rules for the remote arguments.
func validateSSHRemoteCommand(args []string) error {
	if len(args) == 0 {
		return usagef("ssh requires remote arguments: suzumectl ssh <user@host> [flags] [--] <remote-args...>")
	}
	if len(args) > sshMaxRemoteArgs {
		return usagef("too many remote arguments (max %d)", sshMaxRemoteArgs)
	}
	for _, a := range args {
		if len(a) > sshMaxArgBytes {
			return usagef("remote argument is too long (max %d bytes)", sshMaxArgBytes)
		}
		if hasSSHForbiddenRunes(a) {
			return usagef("remote argument contains a control character")
		}
	}
	if !sshRemoteWhitelisted(args) {
		return usagef("remote command is not allowed: only version, admin recover, oauth code approve|deny and oauth dcr pending|approve|deny may run over ssh")
	}
	return nil
}

// shellSingleQuote quotes one word for a POSIX sh remote command line.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// buildRemoteCommand builds the remote command string: a fixed remote binary
// and every argument individually single-quoted for the remote login shell.
func buildRemoteCommand(remoteBin string, remoteArgs []string) string {
	parts := make([]string, 0, len(remoteArgs)+1)
	parts = append(parts, shellSingleQuote(remoteBin))
	for _, a := range remoteArgs {
		parts = append(parts, shellSingleQuote(a))
	}
	return strings.Join(parts, " ")
}

// buildSSHArgs constructs the ssh argv (without the program path):
// optional -p/-i options, "--" to end ssh options, the destination, and the
// quoted remote command. It never adds StrictHostKeyChecking or BatchMode.
func buildSSHArgs(dest string, port int, identity, remoteBin string, remoteArgs []string) ([]string, string) {
	argv := make([]string, 0, 8+len(remoteArgs))
	if port > 0 {
		argv = append(argv, "-p", strconv.Itoa(port))
	}
	if identity != "" {
		argv = append(argv, "-i", identity)
	}
	remoteCommand := buildRemoteCommand(remoteBin, remoteArgs)
	argv = append(argv, "--", dest, remoteCommand)
	return argv, remoteCommand
}

// runSSH implements
// `suzumectl ssh <user@host> [--port <n>] [--identity <file>] [--remote-bin <path>] [--] <remote-args...>`.
func (e *commandEnv) runSSH(args []string) error {
	if err := e.checkFlags("'ssh'", allowedFlags{port: true, identity: true, remoteBin: true}); err != nil {
		return err
	}
	if len(args) < 2 {
		return usagef("ssh requires <user@host> and remote arguments: suzumectl ssh <user@host> [--port <n>] [--identity <file>] [--remote-bin <path>] [--] <remote-args...>")
	}
	dest := args[0]
	remoteArgs := args[1:]
	if err := validateSSHDestination(dest); err != nil {
		return err
	}
	port, err := validateSSHPort(e.opts.port)
	if err != nil {
		return err
	}
	if err := validateSSHIdentity(e.opts.identity); err != nil {
		return err
	}
	remoteBin := e.opts.remoteBin
	if remoteBin == "" {
		remoteBin = sshDefaultRemoteBin
	}
	if err := validateSSHRemoteBin(remoteBin); err != nil {
		return err
	}
	if err := validateSSHRemoteCommand(remoteArgs); err != nil {
		return err
	}
	sshPath, lookErr := sshLookPath("ssh")
	if lookErr != nil || strings.TrimSpace(sshPath) == "" {
		return &sshUnavailableError{
			msg: "ssh executable not found in PATH: install an OpenSSH client and make sure 'ssh' is on PATH",
			err: lookErr,
		}
	}
	argv, _ := buildSSHArgs(dest, port, e.opts.identity, remoteBin, remoteArgs)
	if err := runSSHProcess(context.Background(), sshPath, argv, e.stdin, e.stdout, e.stderr); err != nil {
		return fmt.Errorf("ssh failed: %w", err)
	}
	return nil
}

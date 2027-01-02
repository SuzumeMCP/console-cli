// Command suzumectl is the GUI-free administrator CLI for SuzumeMCP Server.
//
// PR-1 provides the command skeleton: global flags, the version and help
// subcommands, and the exit code contract shared with internal/ipc.
//
// PR-2 adds the local console.sock management commands: admin recover,
// oauth code approve|deny and oauth dcr pending|approve|deny.
//
// PR-3 adds `suzumectl meta` (GET /api/v0/meta over HTTPS with a fail-closed
// URL guard) and routes every server error through internal/errfmt.
//
// PR-4 adds local device key management (`key generate|list|show|delete|register`)
// and per-request RFC 9421 / DPoP signed Console commands (`auth status`,
// `credentials list`).
//
// PR-5 adds the signed Console API operations (overview, nodes, pairing,
// approvals, jobs, activity, audit, logs, credentials revoke|delete) and the
// `ssh` remote management wrapper.
package main

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/console-cli/internal/exitcode"
	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

// Build metadata, overridable at link time with
// -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "dev"
	commit  = "none"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}

// globalOptions holds the flags shared by every subcommand.
type globalOptions struct {
	socket string
	server string
	config string
	json   bool
	help   bool

	// PR-2 action flags. They are parsed with the global flags so they may
	// appear before or after the subcommand; each management command uses
	// only the ones that apply to it.
	yes                     bool
	principal               string
	reason                  string
	acknowledgeRedirectHost bool

	// PR-4 device key flags.
	alg         string
	label       string
	keyDir      string
	key         string
	existingKey string

	// PR-5 ssh wrapper flags.
	port      string
	identity  string
	remoteBin string

	// PR-5 Console API filter / body flags.
	code        string
	limit       string
	since       string
	until       string
	beforeID    string
	action      string
	actorID     string
	actorType   string
	targetType  string
	targetID    string
	outcome     string
	requestID   string
	state       string
	nodeID      string
	principalID string
	status      string
	source      string
	jobID       string
	groupID     string
	all         bool
}

// usageError is an invalid invocation that maps to exitcode.Usage.
type usageError struct {
	msg string
}

func (e *usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}

// run executes suzumectl with args and returns the process exit code. stdin,
// stdout and stderr are injected for tests; getenv supplies env vars
// (os.Getenv in main).
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	opts, positional, err := parseArgs(args, getenv)
	if err != nil {
		if hasJSONFlag(args) {
			writeErrorTo(stderr, err, true)
			return exitcode.Usage
		}
		writeErrorTo(stderr, err, false)
		fmt.Fprintln(stderr, "Run 'suzumectl help' for usage.")
		return exitcode.Usage
	}
	if opts.help {
		writeHelp(stdout)
		return exitcode.OK
	}
	if len(positional) == 0 {
		if opts.json {
			writeErrorTo(stderr, usagef("a command is required"), true)
			return exitcode.Usage
		}
		writeHelp(stderr)
		return exitcode.Usage
	}
	cmd := positional[0]
	rest := positional[1:]
	writeUsageError := func(ferr error) {
		writeErrorTo(stderr, ferr, opts.json)
		if !opts.json {
			fmt.Fprintln(stderr, "Run 'suzumectl help' for usage.")
		}
	}

	env := &commandEnv{
		opts:   opts,
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
		json:   opts.json,
	}

	var cmdErr error
	switch cmd {
	case "help":
		if len(rest) > 0 {
			writeUsageError(usagef("unknown help topic %q", rest[0]))
			return exitcode.Usage
		}
		writeHelp(stdout)
		return exitcode.OK
	case "version":
		if len(rest) > 0 {
			writeUsageError(usagef("version takes no arguments (got %q)", rest[0]))
			return exitcode.Usage
		}
		cmdErr = writeVersion(stdout, opts.json)
	case "admin":
		cmdErr = env.runAdmin(rest)
	case "oauth":
		cmdErr = env.runOAuth(rest)
	case "meta":
		cmdErr = env.runMeta(rest)
	case "key":
		cmdErr = env.runKey(rest)
	case "auth":
		cmdErr = env.runAuth(rest)
	case "credentials":
		cmdErr = env.runCredentials(rest)
	case "overview":
		cmdErr = env.runOverview(rest)
	case "nodes":
		cmdErr = env.runNodes(rest)
	case "pairing":
		cmdErr = env.runPairing(rest)
	case "approvals":
		cmdErr = env.runApprovals(rest)
	case "jobs":
		cmdErr = env.runJobs(rest)
	case "activity":
		cmdErr = env.runActivity(rest)
	case "audit":
		cmdErr = env.runAudit(rest)
	case "logs":
		cmdErr = env.runLogs(rest)
	case "ssh":
		cmdErr = env.runSSH(rest)
	default:
		writeUsageError(usagef("unknown command %q", cmd))
		return exitcode.Usage
	}
	if cmdErr != nil {
		code := exitCodeOfError(cmdErr)
		writeErrorTo(stderr, cmdErr, opts.json)
		if code == exitcode.Usage && !opts.json {
			fmt.Fprintln(stderr, "Run 'suzumectl help' for usage.")
		}
		return code
	}
	return exitcode.OK
}

// commandEnv carries the parsed options and streams of one invocation.
type commandEnv struct {
	opts   *globalOptions
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	json   bool
}

// parseArgs parses the global flags (which may appear before or after the
// subcommand) and returns the remaining positional arguments. Long flags
// accept both "--name value" and "--name=value"; single-dash forms are also
// accepted. "--" ends flag parsing.
func parseArgs(args []string, getenv func(string) string) (*globalOptions, []string, error) {
	opts := &globalOptions{
		socket: ipc.DefaultSocketPath,
		server: "",
		config: "",
	}
	if v := getenv("SUZUMECTL_SOCKET"); v != "" {
		opts.socket = v
	}
	if v := getenv("SUZUMECTL_SERVER"); v != "" {
		opts.server = v
	}
	if v := getenv("SUZUMECTL_CONFIG"); v != "" {
		opts.config = v
	}

	var positional []string
	endFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if endFlags || a == "" || a == "-" || !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		if a == "--" {
			endFlags = true
			continue
		}
		name := strings.TrimPrefix(a, "--")
		if name == a {
			name = strings.TrimPrefix(a, "-")
		}
		val := ""
		hasVal := false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			val = name[eq+1:]
			name = name[:eq]
			hasVal = true
		}
		switch name {
		case "h", "help":
			if hasVal {
				return nil, nil, usagef("flag %q does not take a value", a)
			}
			opts.help = true
		case "json", "yes", "acknowledge-redirect-host", "all":
			b := true
			if hasVal {
				parsed, err := strconv.ParseBool(val)
				if err != nil {
					return nil, nil, usagef("invalid value %q for flag --%s: want true or false", val, name)
				}
				b = parsed
			}
			switch name {
			case "json":
				opts.json = b
			case "yes":
				opts.yes = b
			case "acknowledge-redirect-host":
				opts.acknowledgeRedirectHost = b
			case "all":
				opts.all = b
			}
		case "socket", "server", "config", "principal", "reason", "alg", "label", "key-dir", "key", "auth-key",
			"port", "identity", "remote-bin", "code", "limit", "since", "until", "before-id",
			"action", "actor-id", "actor-type", "target-type", "target-id", "outcome", "request-id",
			"state", "node-id", "principal-id", "status", "source", "job-id", "group-id":
			if !hasVal {
				if i+1 >= len(args) {
					return nil, nil, usagef("flag --%s requires a value", name)
				}
				i++
				val = args[i]
			}
			switch name {
			case "socket":
				opts.socket = val
			case "server":
				opts.server = val
			case "config":
				opts.config = val
			case "principal":
				opts.principal = val
			case "reason":
				opts.reason = val
			case "alg":
				opts.alg = val
			case "label":
				opts.label = val
			case "key-dir":
				opts.keyDir = val
			case "key":
				opts.key = val
			case "auth-key":
				opts.existingKey = val
			case "port":
				opts.port = val
			case "identity":
				opts.identity = val
			case "remote-bin":
				opts.remoteBin = val
			case "code":
				opts.code = val
			case "limit":
				opts.limit = val
			case "since":
				opts.since = val
			case "until":
				opts.until = val
			case "before-id":
				opts.beforeID = val
			case "action":
				opts.action = val
			case "actor-id":
				opts.actorID = val
			case "actor-type":
				opts.actorType = val
			case "target-type":
				opts.targetType = val
			case "target-id":
				opts.targetID = val
			case "outcome":
				opts.outcome = val
			case "request-id":
				opts.requestID = val
			case "state":
				opts.state = val
			case "node-id":
				opts.nodeID = val
			case "principal-id":
				opts.principalID = val
			case "status":
				opts.status = val
			case "source":
				opts.source = val
			case "job-id":
				opts.jobID = val
			case "group-id":
				opts.groupID = val
			}
		default:
			return nil, nil, usagef("unknown flag %q", a)
		}
	}
	return opts, positional, nil
}

// versionInfo is the machine-readable output of `suzumectl version --json`.
type versionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

func currentVersionInfo() versionInfo {
	return versionInfo{
		Version:   version,
		Commit:    commit,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
}

func writeVersion(w io.Writer, asJSON bool) error {
	info := currentVersionInfo()
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(info); err != nil {
			return fmt.Errorf("write version JSON: %w", err)
		}
		return nil
	}
	_, err := fmt.Fprintf(w, "suzumectl %s (commit %s)\ngo: %s\nos/arch: %s/%s\n",
		info.Version, info.Commit, info.GoVersion, info.OS, info.Arch)
	if err != nil {
		return fmt.Errorf("write version: %w", err)
	}
	return nil
}

// writeHelp prints the subcommand list and the exit code contract.
func writeHelp(w io.Writer) {
	const help = `suzumectl - GUI-free administrator CLI for SuzumeMCP Server

Usage:
  suzumectl [global flags] <command> [arguments]

Commands:
  admin recover [<principal_id>] [--principal <id>] [--yes]
        Revoke every existing Console session and refresh token of the
        administrator (SSH/MFA recovery) and record recovery_via_cli in the
        audit log. Asks for confirmation unless --yes is given; fails closed
        (exit 2) when stdin is not an interactive terminal.
  oauth code approve <8-digit code> [--yes] [--acknowledge-redirect-host]
        Approve the pending OAuth authorization request for the 8-digit code
  oauth code deny <8-digit code> [--yes] [--reason <text>]
        Deny the pending OAuth authorization request for the 8-digit code
  oauth dcr pending
        List dynamic client registrations (DCR) waiting for approval
  oauth dcr approve <client_id> [--yes]
        Approve a pending DCR client
  oauth dcr deny <client_id> [--yes] [--reason <text>]
        Deny and delete a pending DCR client
  meta [--server <url>] [--json]
        Fetch GET <server>/api/v0/meta and print server version,
        api_version, profiles, features and limits. --server or
        SUZUMECTL_SERVER is required; https:// is required except for
        loopback hosts (127.0.0.1, ::1, localhost) which may use http://.
  key generate [--alg rfc9421|dpop] [--label <text>] [--key-dir <dir>]
        Generate a local ECDSA P-256 device key (rfc9421 is the default and
        signs requests with RFC 9421; dpop signs DPoP proofs). The private key
        is stored with 0600 permissions and never printed.
  key list [--key-dir <dir>]
        List locally stored device keys (public metadata only)
  key show <name-or-key-id> [--key-dir <dir>]
        Show a key's public metadata and public_key (base64 SPKI DER)
  key delete <name-or-key-id> [--yes] [--key-dir <dir>]
        Delete a locally stored device key (requires confirmation or --yes)
  key register --server <url> --key <name-or-key-id> --label <label> [--auth-key <name-or-key-id>]
        Register a device key with the server. Uses an existing registered
        device key (--auth-key) plus a TOTP reauth (scope keys.manage,
        target_id "new") to call POST /console/v0/auth/device-keys. Without a
        registered key it prints the first-registration instructions and
        public_key/alg/key_id/jkt.
  auth status --server <url> --key <name-or-key-id>
        Sign GET /console/v0/auth/me per request and report auth_method/key_id
  credentials list --server <url> --key <name-or-key-id>
        List the authenticated administrator's Console credentials
  credentials revoke <id> --server <url> --key <name> [--yes]
        Disable a Console credential (POST /console/v0/auth/credentials/{id}/disable)
        after a non-echoed TOTP reauth (action_scope admin.credential.manage,
        target_id <id>) and confirmation; non-interactive runs without --yes
        fail closed before any request is sent.
  credentials delete <id> --server <url> --key <name> [--yes]
        Delete a Console credential (DELETE /console/v0/auth/credentials/{id})
        with the same single-use reauth and confirmation rules.
  overview --server <url> --key <name-or-key-id>
        Signed GET /console/v0/overview (overall summary)
  nodes list [--all] [--group-id <id>] --server <url> --key <name>
        Signed GET /console/v0/nodes
  nodes get <node-id> --server <url> --key <name>
        Signed GET /console/v0/nodes/{id}
  pairing list [--status <status>] --server <url> --key <name>
        Signed GET /console/v0/nodes/pairings
  pairing approve <id> --code <code> --server <url> --key <name>
        Signed POST /console/v0/nodes/pairings/{id}/decision
        ({"decision":"approve","code":...}; 8-character Crockford Base32 code)
  pairing deny <id> --server <url> --key <name>
        Signed POST /console/v0/nodes/pairings/{id}/decision
        ({"decision":"deny"})
  approvals list [--status <status>] --server <url> --key <name>
        Signed GET /console/v0/approvals
  approvals get <id> --server <url> --key <name>
        Signed GET /console/v0/approvals/{id}
  approvals approve <id> [--reason <text>] --server <url> --key <name>
        Signed POST /console/v0/approvals/{id}/decision
        ({"decision":"approve","reason":...})
  approvals deny <id> [--reason <text>] --server <url> --key <name>
        Signed POST /console/v0/approvals/{id}/decision
        ({"decision":"deny","reason":...})
  jobs list [--limit <n>] [--state <s>] [--node-id <id>] [--principal-id <id>] --server <url> --key <name>
        Signed GET /console/v0/jobs
  jobs get <id> --server <url> --key <name>
        Signed GET /console/v0/jobs/{id}
  activity list [--actor-id <id>] [--action <s>] [--outcome <s>] [--since <unix>]
      [--until <unix>] [--before-id <n>] [--limit <n>] --server <url> --key <name>
        Signed GET /console/v0/activity (AI activity)
  audit list [--actor-type <t>] [--actor-id <id>] [--action <s>] [--target-type <t>]
      [--target-id <id>] [--outcome <s>] [--request-id <id>] [--since <unix>]
      [--until <unix>] [--before-id <n>] [--limit <n>] --server <url> --key <name>
        Signed GET /console/v0/audit
  logs tail [--source job|node] [--node-id <id>] [--job-id <id>] [--since <unix>]
      [--until <unix>] [--limit <n>] --server <url> --key <name>
        Signed GET /console/v0/logs
  ssh <user@host> [--port <n>] [--identity <file>] [--remote-bin <path>] [--] <remote-args...>
        Run a whitelisted suzumectl command on the server over SSH. This
        machine runs the OpenSSH ssh binary directly (no local shell) with a
        fixed argument array and "--" before the destination. Only
        "version", "admin recover", "oauth code approve|deny" and
        "oauth dcr pending|approve|deny" are allowed remotely; every remote
        argument is passed to the remote shell individually single-quoted.
        Destinations starting with '-' are rejected and OpenSSH settings
        (StrictHostKeyChecking, BatchMode) are left to the user's config.
        Pass "--" before remote arguments that start with '-'.
  version   Print version, commit, Go version and OS/arch (with --json for JSON)
  help      Print this help and the exit code contract

Global flags (accepted before or after the subcommand):
  --socket PATH   Local Console Unix socket path
                  (default ` + ipc.DefaultSocketPath + `; env SUZUMECTL_SOCKET)
  --server URL    Server base URL (required by 'meta' and the signed Console
                  API commands; env SUZUMECTL_SERVER)
  --config PATH   Configuration file path (env SUZUMECTL_CONFIG)
  --json          Emit machine-readable JSON; with --json errors are written
                  to stderr as {"error":{code,http_status,retryable,detail,hint}}
  --yes           Skip the interactive confirmation of a management action
  --principal ID  Administrator principal for 'admin recover' (required) and
                  optional attribution for 'oauth code approve|deny'
  --reason TEXT   Decision reason for 'oauth code deny', 'oauth dcr deny'
                  and 'approvals approve|deny'
  --acknowledge-redirect-host
                  Acknowledge the danger phishing warning for
                  'oauth code approve'
  --alg rfc9421|dpop
                  Device key algorithm for 'key generate'
  --label TEXT    Device key label for 'key generate' / 'key register'
  --key-dir PATH  Local device key directory (default
                  <UserConfigDir>/suzumectl/keys)
  --key NAME      Device key for the signed Console API commands 'overview',
                  'nodes', 'pairing', 'approvals', 'jobs', 'activity', 'audit',
                  'logs', 'credentials ...', 'auth status' and 'key register'
                  (local name, key_id, server id or jkt)
  --auth-key NAME Existing registered device key used to authenticate
                  'key register'
  --port N        SSH port (integer 1..65535) for 'ssh'
  --identity FILE SSH identity file for 'ssh' (must exist; its contents are
                  not read)
  --remote-bin PATH
                  Remote suzumectl binary path for 'ssh' (default suzumectl)
  --code CODE     8-character Crockford Base32 confirmation code for
                  'pairing approve'
  --limit N       Page size for jobs/activity/audit list and logs tail
  --since UNIX    Lower bound (Unix seconds) for activity/audit/logs
  --until UNIX    Upper bound (Unix seconds) for activity/audit/logs
  --before-id N   Cursor (this id or older) for activity/audit
  --action S      Filter: action for activity/audit
  --actor-id ID   Filter: actor id for activity/audit
  --actor-type T  Filter: actor type (owner/ai/node/client/system/cli) for audit
  --target-type T Filter: target type for audit
  --target-id ID  Filter: target id for audit
  --outcome S     Filter: outcome (success/failure/denied) for activity/audit
  --request-id ID Filter: request id for audit
  --state S       Filter: job state for jobs list
  --node-id ID    Filter: node id for jobs list and logs tail
  --principal-id ID Filter: principal id for jobs list
  --status S      Filter: status for pairing list and approvals list
  --source S      Filter: log source (job/node) for logs tail
  --job-id ID     Filter: job id for logs tail
  --group-id ID   Filter: node group for nodes list
  --all           Include all entries (nodes list)
  -h, --help      Print this help and exit 0

Environment:
  SUZUMECTL_SOCKET   Default for --socket
  SUZUMECTL_SERVER   Default for --server
  SUZUMECTL_CONFIG   Default for --config

Exit codes:
  0  success
  1  general failure
  2  invalid arguments or usage
  3  authentication or permission denied
  4  connection failed or console socket not found
  5  canceled
`
	_, _ = io.WriteString(w, help)
}

// hasJSONFlag reports whether args request --json output. It is used before
// parseArgs succeeds so global flag parse errors and unknown commands also
// emit the machine-readable error envelope when --json was asked for.
func hasJSONFlag(args []string) bool {
	want := false
	for _, a := range args {
		if a == "--" {
			break
		}
		name := strings.TrimPrefix(a, "--")
		if name == a {
			name = strings.TrimPrefix(a, "-")
		}
		if name == "json" {
			want = true
			continue
		}
		if eq := strings.IndexByte(name, '='); eq >= 0 && name[:eq] == "json" {
			if b, err := strconv.ParseBool(name[eq+1:]); err == nil {
				want = b
			} else {
				want = true
			}
		}
	}
	return want
}

// exitCodeOfError maps an error to the suzumectl exit code contract.
func exitCodeOfError(err error) int {
	if err == nil {
		return exitcode.OK
	}
	var ue *usageError
	switch {
	case stderrors.As(err, &ue):
		return exitcode.Usage
	case stderrors.Is(err, context.Canceled):
		return exitcode.Canceled
	case stderrors.Is(err, ipc.ErrAuth):
		return exitcode.Auth
	case stderrors.Is(err, ipc.ErrInvalidSocketPath), stderrors.Is(err, ipc.ErrInvalidRequestPath):
		return exitcode.Usage
	case stderrors.Is(err, ipc.ErrUnavailable), stderrors.Is(err, context.DeadlineExceeded):
		return exitcode.Unavailable
	default:
		return exitcode.Failure
	}
}

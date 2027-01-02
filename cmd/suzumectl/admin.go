package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

// Local Console socket routes (SuzumeMCP/server internal/consoleipc).
const (
	pathAdminRecover     = "/v0/admin/recover"
	pathOAuthCodeApprove = "/v0/oauth/code/approve"
	pathOAuthCodeDeny    = "/v0/oauth/code/deny"
	pathOAuthDCRPending  = "/v0/oauth/dcr/pending"
	// dcrPathPrefix is joined with "<url.PathEscape(client_id)>/{approve,deny}".
	dcrPathPrefix = "/v0/oauth/dcr/"
)

// adminRecoverRequest mirrors the JSON body of POST /v0/admin/recover.
type adminRecoverRequest struct {
	PrincipalID string `json:"principal_id"`
}

// recoverResult mirrors core.RecoverResult returned by POST /v0/admin/recover.
type recoverResult struct {
	PrincipalID     string `json:"principal_id"`
	TokensRevoked   int64  `json:"tokens_revoked"`
	SessionsRevoked int64  `json:"sessions_revoked"`
	Action          string `json:"action"`
}

// runAdmin implements `suzumectl admin ...`.
func (e *commandEnv) runAdmin(args []string) error {
	if len(args) == 0 {
		return usagef("admin requires a subcommand: admin recover [<principal_id>] [--principal <id>] [--yes]")
	}
	switch args[0] {
	case "recover":
		return e.adminRecover(args[1:])
	default:
		return usagef("unknown admin subcommand %q (available: recover)", args[0])
	}
}

// adminRecover implements `suzumectl admin recover [<principal_id>] [--principal <id>] [--yes]`.
func (e *commandEnv) adminRecover(args []string) error {
	if err := e.rejectFlags("'admin recover'", true, true, false, false); err != nil {
		return err
	}
	if len(args) > 1 {
		return usagef("admin recover takes at most one positional principal id")
	}
	principalID := strings.TrimSpace(e.opts.principal)
	if len(args) == 1 {
		positional := strings.TrimSpace(args[0])
		if principalID != "" && positional != "" {
			return usagef("principal id given both with --principal and as an argument; pass only one")
		}
		if positional != "" {
			principalID = positional
		}
	}
	if err := validatePrincipalID(principalID); err != nil {
		return err
	}
	client, err := ipc.NewClient(e.opts.socket)
	if err != nil {
		return err
	}
	defer client.Close()

	prompt := fmt.Sprintf("WARNING: admin recover revokes ALL existing sessions and refresh tokens of principal '%s'.\n"+
		"The recovery is recorded in the audit log (recovery_via_cli) and cannot be undone.\nProceed?",
		escapeControl(principalID))
	if err := e.confirm(prompt); err != nil {
		return err
	}

	resp, err := client.Post(context.Background(), pathAdminRecover, adminRecoverRequest{PrincipalID: principalID})
	if err != nil {
		return err
	}
	if e.json {
		return writeRawJSON(e.stdout, resp)
	}
	var res recoverResult
	if err := resp.DecodeJSON(&res); err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout,
		"Administrator recovered\n  principal_id: %s\n  sessions_revoked: %d\n  tokens_revoked: %d\n  action: %s\n",
		escapeControl(res.PrincipalID), res.SessionsRevoked, res.TokensRevoked, escapeControl(res.Action))
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// allowedFlags lists which action flags a command accepts.
type allowedFlags struct {
	yes, principal, reason, ack          bool
	alg, label, keyDir, key, existingKey bool

	// PR-5 ssh wrapper flags.
	port, identity, remoteBin bool

	// PR-5 Console API filter / body flags.
	code, limit, since, until, beforeID   bool
	action, actorID, actorType            bool
	targetType, targetID, outcome         bool
	requestID, state, nodeID, principalID bool
	status, source, jobID, groupID, all   bool
}

// checkFlags refuses action flags that do not apply to cmd.
func (e *commandEnv) checkFlags(cmd string, a allowedFlags) error {
	if e.opts.yes && !a.yes {
		return usagef("--yes is not valid for %s", cmd)
	}
	if e.opts.principal != "" && !a.principal {
		return usagef("--principal is not valid for %s", cmd)
	}
	if e.opts.reason != "" && !a.reason {
		return usagef("--reason is not valid for %s", cmd)
	}
	if e.opts.acknowledgeRedirectHost && !a.ack {
		return usagef("--acknowledge-redirect-host is not valid for %s", cmd)
	}
	if e.opts.alg != "" && !a.alg {
		return usagef("--alg is not valid for %s", cmd)
	}
	if e.opts.label != "" && !a.label {
		return usagef("--label is not valid for %s", cmd)
	}
	if e.opts.keyDir != "" && !a.keyDir {
		return usagef("--key-dir is not valid for %s", cmd)
	}
	if e.opts.key != "" && !a.key {
		return usagef("--key is not valid for %s", cmd)
	}
	if e.opts.existingKey != "" && !a.existingKey {
		return usagef("--auth-key is not valid for %s", cmd)
	}
	if e.opts.port != "" && !a.port {
		return usagef("--port is not valid for %s", cmd)
	}
	if e.opts.identity != "" && !a.identity {
		return usagef("--identity is not valid for %s", cmd)
	}
	if e.opts.remoteBin != "" && !a.remoteBin {
		return usagef("--remote-bin is not valid for %s", cmd)
	}
	if e.opts.code != "" && !a.code {
		return usagef("--code is not valid for %s", cmd)
	}
	if e.opts.limit != "" && !a.limit {
		return usagef("--limit is not valid for %s", cmd)
	}
	if e.opts.since != "" && !a.since {
		return usagef("--since is not valid for %s", cmd)
	}
	if e.opts.until != "" && !a.until {
		return usagef("--until is not valid for %s", cmd)
	}
	if e.opts.beforeID != "" && !a.beforeID {
		return usagef("--before-id is not valid for %s", cmd)
	}
	if e.opts.action != "" && !a.action {
		return usagef("--action is not valid for %s", cmd)
	}
	if e.opts.actorID != "" && !a.actorID {
		return usagef("--actor-id is not valid for %s", cmd)
	}
	if e.opts.actorType != "" && !a.actorType {
		return usagef("--actor-type is not valid for %s", cmd)
	}
	if e.opts.targetType != "" && !a.targetType {
		return usagef("--target-type is not valid for %s", cmd)
	}
	if e.opts.targetID != "" && !a.targetID {
		return usagef("--target-id is not valid for %s", cmd)
	}
	if e.opts.outcome != "" && !a.outcome {
		return usagef("--outcome is not valid for %s", cmd)
	}
	if e.opts.requestID != "" && !a.requestID {
		return usagef("--request-id is not valid for %s", cmd)
	}
	if e.opts.state != "" && !a.state {
		return usagef("--state is not valid for %s", cmd)
	}
	if e.opts.nodeID != "" && !a.nodeID {
		return usagef("--node-id is not valid for %s", cmd)
	}
	if e.opts.principalID != "" && !a.principalID {
		return usagef("--principal-id is not valid for %s", cmd)
	}
	if e.opts.status != "" && !a.status {
		return usagef("--status is not valid for %s", cmd)
	}
	if e.opts.source != "" && !a.source {
		return usagef("--source is not valid for %s", cmd)
	}
	if e.opts.jobID != "" && !a.jobID {
		return usagef("--job-id is not valid for %s", cmd)
	}
	if e.opts.groupID != "" && !a.groupID {
		return usagef("--group-id is not valid for %s", cmd)
	}
	if e.opts.all && !a.all {
		return usagef("--all is not valid for %s", cmd)
	}
	return nil
}

// rejectFlags refuses action flags that do not apply to the current command.
func (e *commandEnv) rejectFlags(cmd string, allowYes, allowPrincipal, allowReason, allowAck bool) error {
	return e.checkFlags(cmd, allowedFlags{yes: allowYes, principal: allowPrincipal, reason: allowReason, ack: allowAck})
}

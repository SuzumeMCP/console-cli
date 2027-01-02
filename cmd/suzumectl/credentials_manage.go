package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/SuzumeMCP/console-cli/internal/consoleclient"
)

// credentialResult mirrors the 200 response of credential disable/delete
// (internal/entry/console/console.go):
//
//	{"credential_id":"...","status":"disabled"} / {"credential_id":"...","status":"deleted"}
type credentialResult struct {
	CredentialID string `json:"credential_id"`
	Status       string `json:"status"`
}

// credentialsAdminAction implements `credentials revoke <id>` (disable) and
// `credentials delete <id>`. Both require a single-use reauth token with
// action_scope admin.credential.manage and target_id = the credential id,
// obtained with a fresh non-echoed TOTP code. A non-interactive run without
// --yes fails closed (exit 2) before any TOTP prompt or HTTP request.
func (e *commandEnv) credentialsAdminAction(action, id string) error {
	cmd := fmt.Sprintf("'credentials %s'", action)
	if err := e.checkFlags(cmd, allowedFlags{yes: true, key: true, keyDir: true}); err != nil {
		return err
	}
	if err := validateResourceID("credential id", id); err != nil {
		return err
	}
	var prompt, heading, fallbackStatus string
	switch action {
	case "revoke":
		prompt = fmt.Sprintf("Revoke (disable) Console credential '%s'?\n"+
			"This needs a fresh TOTP reauth (admin.credential.manage). Proceed?", escapeControl(id))
		heading = "Credential revoked"
		fallbackStatus = "disabled"
	case "delete":
		prompt = fmt.Sprintf("Permanently delete Console credential '%s'?\n"+
			"This needs a fresh TOTP reauth (admin.credential.manage) and cannot be undone. Proceed?", escapeControl(id))
		heading = "Credential deleted"
		fallbackStatus = "deleted"
	default:
		return usagef("unknown credentials action %q", action)
	}
	// Confirmation is checked before the TOTP prompt and before any network
	// request, so a non-interactive invocation without --yes fails closed.
	if err := e.confirm(prompt); err != nil {
		return err
	}
	client, err := e.openSignedConsoleClient(cmd)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx := context.Background()

	code, err := readTOTPCode(e)
	if err != nil {
		return err
	}
	if err := validateTOTPCode(code); err != nil {
		return err
	}
	// Single-use reauth bound to this credential id; the token is never
	// printed, logged or included in errors.
	reauthToken, err := client.Reauth(ctx, consoleclient.ScopeAdminCredentialManage, id, code)
	if err != nil {
		return err
	}
	var resp *consoleclient.Response
	switch action {
	case "revoke":
		resp, err = client.DisableCredential(ctx, id, reauthToken)
	default:
		resp, err = client.DeleteCredential(ctx, id, reauthToken)
	}
	if err != nil {
		return err
	}
	if e.json {
		return writeSanitizedJSON(e.stdout, resp.Body)
	}
	var res credentialResult
	decErr := consoleclient.DecodeJSON(resp.Body, &res)
	if decErr != nil {
		return decErr
	}
	status := res.Status
	if status == "" {
		status = fallbackStatus
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", heading)
	writeField(&b, "credential_id", res.CredentialID)
	writeField(&b, "status", status)
	if _, werr := io.WriteString(e.stdout, b.String()); werr != nil {
		return fmt.Errorf("write output: %w", werr)
	}
	return nil
}

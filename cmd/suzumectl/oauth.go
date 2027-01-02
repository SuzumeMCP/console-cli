package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

// oauthCodeRequest mirrors the JSON body of POST /v0/oauth/code/approve and
// POST /v0/oauth/code/deny (internal/consoleipc/server.go).
type oauthCodeRequest struct {
	RequestID               string `json:"request_id"`
	Code                    string `json:"code"`
	AcknowledgeRedirectHost bool   `json:"acknowledge_redirect_host"`
	Reason                  string `json:"reason"`
	PrincipalID             string `json:"principal_id"`
}

// dcrDenyRequest mirrors the optional JSON body of
// POST /v0/oauth/dcr/{client_id}/deny.
type dcrDenyRequest struct {
	Reason string `json:"reason"`
}

// phishingWarning mirrors oauth.PhishingWarning.
type phishingWarning struct {
	Level     string   `json:"level"`
	Reasons   []string `json:"reasons"`
	MessageJA string   `json:"message_ja"`
}

// decideResult mirrors oauth.DecideResult returned by the code approve/deny
// routes.
type decideResult struct {
	RequestID                string          `json:"request_id"`
	Decision                 string          `json:"decision"`
	ClientID                 string          `json:"client_id"`
	RedirectURI              string          `json:"redirect_uri"`
	DecidedAt                int64           `json:"decided_at"`
	AcknowledgedRedirectHost bool            `json:"acknowledged_redirect_host"`
	PhishingWarning          phishingWarning `json:"phishing_warning"`
}

// dcrClientView mirrors oauth.DCRClientView returned by the DCR pending,
// approve and deny routes.
type dcrClientView struct {
	ClientID                string          `json:"client_id"`
	ClientName              string          `json:"client_name"`
	ClientURI               string          `json:"client_uri,omitempty"`
	RedirectURIs            []string        `json:"redirect_uris"`
	RedirectHosts           []string        `json:"redirect_hosts"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types,omitempty"`
	Scope                   string          `json:"scope"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	RegistrationMethod      string          `json:"registration_method"`
	RegistrationStatus      string          `json:"registration_status"`
	CreatedAt               int64           `json:"created_at"`
	ExpiresAt               int64           `json:"expires_at"`
	RemainingSec            int64           `json:"remaining_sec"`
	PhishingWarning         phishingWarning `json:"phishing_warning"`
	ApprovedAt              int64           `json:"approved_at,omitempty"`
	ApprovedBy              string          `json:"approved_by,omitempty"`
}

// dcrDenyResult mirrors core.DCRDenyResult returned by the DCR deny route.
type dcrDenyResult struct {
	ClientID string `json:"client_id"`
	Status   string `json:"status"`
	Deleted  bool   `json:"deleted"`
}

// runOAuth implements `suzumectl oauth ...`.
func (e *commandEnv) runOAuth(args []string) error {
	if len(args) == 0 {
		return usagef("oauth requires a subcommand: oauth code approve|deny <8-digit code>, oauth dcr pending|approve <client_id>|deny <client_id>")
	}
	switch args[0] {
	case "code":
		return e.runOAuthCode(args[1:])
	case "dcr":
		return e.runOAuthDCR(args[1:])
	default:
		return usagef("unknown oauth subcommand %q (available: code, dcr)", args[0])
	}
}

// runOAuthCode implements `suzumectl oauth code approve|deny <8-digit code>`.
func (e *commandEnv) runOAuthCode(args []string) error {
	if len(args) == 0 {
		return usagef("oauth code requires an action: approve <8-digit code> or deny <8-digit code>")
	}
	action := args[0]
	approve := false
	switch action {
	case "approve":
		approve = true
	case "deny":
	default:
		return usagef("unknown oauth code action %q (available: approve, deny)", action)
	}
	rest := args[1:]
	if len(rest) != 1 {
		return usagef("oauth code %s requires exactly one 8-digit code", action)
	}
	code := rest[0]
	if err := validateOAuthCode(code); err != nil {
		return err
	}
	cmdName := "'oauth code " + action + "'"
	if err := e.rejectFlags(cmdName, true, true, true, approve); err != nil {
		return err
	}
	principalID := ""
	if e.opts.principal != "" {
		principalID = strings.TrimSpace(e.opts.principal)
		if err := validatePrincipalID(principalID); err != nil {
			return usagef("invalid --principal value: %v", err)
		}
	}
	reason, err := validateReason(e.opts.reason)
	if err != nil {
		return err
	}
	acknowledge := approve && e.opts.acknowledgeRedirectHost

	client, err := ipc.NewClient(e.opts.socket)
	if err != nil {
		return err
	}
	defer client.Close()

	var prompt string
	switch {
	case approve && acknowledge:
		prompt = "Approve the pending OAuth authorization request for the supplied 8-digit code?\n" +
			"This acknowledges the redirect-host phishing warning and issues tokens to the requesting client.\nProceed?"
	case approve:
		prompt = "Approve the pending OAuth authorization request for the supplied 8-digit code?\n" +
			"This issues tokens to the requesting client.\nProceed?"
	default:
		prompt = "Deny the pending OAuth authorization request for the supplied 8-digit code?\n" +
			"The requesting client will not receive tokens.\nProceed?"
	}
	if err := e.confirm(prompt); err != nil {
		return err
	}

	path := pathOAuthCodeDeny
	if approve {
		path = pathOAuthCodeApprove
	}
	req := oauthCodeRequest{
		RequestID:               "",
		Code:                    code,
		AcknowledgeRedirectHost: acknowledge,
		Reason:                  reason,
		PrincipalID:             principalID,
	}
	resp, err := client.Post(context.Background(), path, req)
	if err != nil {
		return err
	}
	if e.json {
		return writeRawJSON(e.stdout, resp)
	}
	var res decideResult
	if err := resp.DecodeJSON(&res); err != nil {
		return err
	}
	return writeDecideResult(e.stdout, res)
}

// runOAuthDCR implements `suzumectl oauth dcr pending|approve|deny`.
func (e *commandEnv) runOAuthDCR(args []string) error {
	if len(args) == 0 {
		return usagef("oauth dcr requires an action: pending, approve <client_id> or deny <client_id>")
	}
	switch args[0] {
	case "pending":
		if len(args) != 1 {
			return usagef("oauth dcr pending takes no arguments")
		}
		return e.dcrPending()
	case "approve":
		if len(args) != 2 {
			return usagef("oauth dcr approve requires exactly one client_id")
		}
		return e.dcrDecide(args[1], true)
	case "deny":
		if len(args) != 2 {
			return usagef("oauth dcr deny requires exactly one client_id")
		}
		return e.dcrDecide(args[1], false)
	default:
		return usagef("unknown oauth dcr action %q (available: pending, approve, deny)", args[0])
	}
}

// dcrPending implements `suzumectl oauth dcr pending`.
func (e *commandEnv) dcrPending() error {
	if err := e.rejectFlags("'oauth dcr pending'", false, false, false, false); err != nil {
		return err
	}
	client, err := ipc.NewClient(e.opts.socket)
	if err != nil {
		return err
	}
	defer client.Close()
	resp, err := client.Get(context.Background(), pathOAuthDCRPending)
	if err != nil {
		return err
	}
	if e.json {
		return writeRawJSON(e.stdout, resp)
	}
	var views []dcrClientView
	if err := resp.DecodeJSON(&views); err != nil {
		return err
	}
	return writeDCRPending(e.stdout, views)
}

// dcrDecide implements `suzumectl oauth dcr approve|deny <client_id>`.
func (e *commandEnv) dcrDecide(clientID string, approve bool) error {
	cmdName := "'oauth dcr deny'"
	if approve {
		cmdName = "'oauth dcr approve'"
	}
	if err := e.rejectFlags(cmdName, true, false, !approve, false); err != nil {
		return err
	}
	if err := validateClientID(clientID); err != nil {
		return err
	}
	reason, err := validateReason(e.opts.reason)
	if err != nil {
		return err
	}
	client, err := ipc.NewClient(e.opts.socket)
	if err != nil {
		return err
	}
	defer client.Close()

	var prompt string
	if approve {
		prompt = fmt.Sprintf("Approve DCR client '%s'?\nThe client will be allowed to use the OAuth server.\nProceed?",
			escapeControl(clientID))
	} else {
		prompt = fmt.Sprintf("Deny and permanently delete pending DCR client '%s'?\nThe client_id cannot be reused.\nProceed?",
			escapeControl(clientID))
	}
	if err := e.confirm(prompt); err != nil {
		return err
	}

	escaped := url.PathEscape(clientID)
	ctx := context.Background()
	var resp *ipc.Response
	if approve {
		// The approve route takes no fields; send an empty body.
		resp, err = client.Post(ctx, dcrPathPrefix+escaped+"/approve", nil)
	} else {
		resp, err = client.Post(ctx, dcrPathPrefix+escaped+"/deny", dcrDenyRequest{Reason: reason})
	}
	if err != nil {
		return err
	}
	if e.json {
		return writeRawJSON(e.stdout, resp)
	}
	if approve {
		var view dcrClientView
		if err := resp.DecodeJSON(&view); err != nil {
			return err
		}
		return writeDCRViewResult(e.stdout, "DCR client approved", view)
	}
	var res dcrDenyResult
	if err := resp.DecodeJSON(&res); err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.stdout, "DCR client denied\n  client_id: %s\n  status: %s\n  deleted: %t\n",
		escapeControl(res.ClientID), escapeControl(res.Status), res.Deleted)
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

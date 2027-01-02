package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"text/tabwriter"

	"github.com/SuzumeMCP/console-cli/internal/consoleclient"
	"github.com/SuzumeMCP/console-cli/internal/devicekey"
)

// openSignedConsoleClient validates --server / --key, loads the local device
// key and returns a per-request signed Console client.
func (e *commandEnv) openSignedConsoleClient(cmd string) (*consoleclient.Client, error) {
	if strings.TrimSpace(e.opts.key) == "" {
		return nil, usagef("--key <name-or-key-id> is required for %s", cmd)
	}
	base, err := consoleclient.NormalizeServerBase(e.opts.server)
	if err != nil {
		return nil, usagef("%s", err.Error())
	}
	dir, err := e.deviceKeyDir()
	if err != nil {
		return nil, err
	}
	key, err := devicekey.Load(dir, e.opts.key)
	if err != nil {
		return nil, keyRefError(err, e.opts.key)
	}
	return consoleclient.New(base, key, consoleclient.Options{})
}

// consoleGet performs a signed GET and renders the response (server JSON
// as-is with --json, or the provided human renderer).
func (e *commandEnv) consoleGet(cmd, path string, query url.Values, render func(io.Writer, []byte) error) error {
	client, err := e.openSignedConsoleClient(cmd)
	if err != nil {
		return err
	}
	defer client.Close()
	resp, err := client.Get(context.Background(), path, query, nil)
	if err != nil {
		return err
	}
	return e.renderConsoleResponse(resp, render)
}

// consolePost performs a signed POST with a JSON body and renders the
// response.
func (e *commandEnv) consolePost(cmd, path string, payload any, render func(io.Writer, []byte) error) error {
	client, err := e.openSignedConsoleClient(cmd)
	if err != nil {
		return err
	}
	defer client.Close()
	resp, err := client.PostJSON(context.Background(), path, nil, payload, nil)
	if err != nil {
		return err
	}
	return e.renderConsoleResponse(resp, render)
}

func (e *commandEnv) renderConsoleResponse(resp *consoleclient.Response, render func(io.Writer, []byte) error) error {
	if resp == nil {
		return fmt.Errorf("server returned no response")
	}
	if e.json {
		return writeSanitizedJSON(e.stdout, resp.Body)
	}
	return render(e.stdout, resp.Body)
}

// ---------------------------------------------------------------- responses

// consoleOverview mirrors board.Overview (GET /console/v0/overview).
type consoleOverview struct {
	Threads       int64  `json:"threads"`
	Posts         int64  `json:"posts"`
	Mail          int64  `json:"mail"`
	Attachments   int64  `json:"attachments"`
	Events        int64  `json:"events"`
	Schema        string `json:"schema"`
	SchemaVersion string `json:"schema_version"`
}

// nodeView mirrors nodes.NodeView (GET /console/v0/nodes, /nodes/{id}).
type nodeView struct {
	NodeID          string `json:"node_id"`
	Name            string `json:"name"`
	Platform        string `json:"platform"`
	Software        string `json:"software"`
	Protocol        string `json:"protocol"`
	ManifestHash    string `json:"manifest_hash"`
	GroupID         string `json:"group_id"`
	Status          string `json:"status"`
	ConnectionState string `json:"connection_state"`
	LastHeartbeatAt int64  `json:"last_heartbeat_at"`
	PairedAt        int64  `json:"paired_at"`
	ApprovedBy      string `json:"approved_by"`
	Sign            string `json:"sign"`
	SignExpiresAt   int64  `json:"sign_expires_at"`
}

// pairingView mirrors core.PairingView.
type pairingView struct {
	PairingID  string   `json:"pairing_id"`
	Status     string   `json:"status"`
	Name       string   `json:"name"`
	Platform   string   `json:"platform"`
	Software   string   `json:"software"`
	Host       string   `json:"host"`
	Tags       []string `json:"tags"`
	NodeID     string   `json:"node_id"`
	Mismatches int      `json:"mismatches"`
	HasKey     bool     `json:"has_node_key"`
	CreatedAt  int64    `json:"created_at"`
	ExpiresAt  int64    `json:"expires_at"`
	RevealedAt int64    `json:"revealed_at"`
	DecidedAt  int64    `json:"decided_at"`
	DecidedBy  string   `json:"decided_by"`
}

type pairingDecisionRequest struct {
	Decision string `json:"decision"`
	Code     string `json:"code,omitempty"`
}

// approvalView mirrors core.ApprovalView.
type approvalView struct {
	ID             string          `json:"id"`
	PrincipalID    string          `json:"principal_id"`
	Kind           string          `json:"kind"`
	NodeID         string          `json:"node_id"`
	Operation      string          `json:"operation"`
	Request        json.RawMessage `json:"request"`
	RequestHash    string          `json:"request_hash"`
	Status         string          `json:"status"`
	CreatedAt      int64           `json:"created_at"`
	ExpiresAt      int64           `json:"expires_at"`
	DecidedAt      int64           `json:"decided_at"`
	DecidedBy      string          `json:"decided_by"`
	DecisionReason string          `json:"decision_reason"`
	ConsumedAt     int64           `json:"consumed_at"`
}

type approvalDecisionRequest struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// jobView mirrors jobs.JobView.
type jobView struct {
	ID                   string          `json:"id"`
	PrincipalID          string          `json:"principal_id"`
	NodeID               string          `json:"node_id"`
	TargetID             *string         `json:"target_id"`
	Operation            string          `json:"operation"`
	OperationHash        string          `json:"operation_hash"`
	Args                 json.RawMessage `json:"args"`
	State                string          `json:"state"`
	Live                 bool            `json:"live"`
	ApprovalID           string          `json:"approval_id"`
	ResultState          string          `json:"result_state"`
	Result               json.RawMessage `json:"result"`
	ErrorCode            string          `json:"error_code"`
	FrameCount           int64           `json:"frame_count"`
	EventCount           int64           `json:"event_count"`
	EventsBytes          int64           `json:"events_bytes"`
	ContentTotalBytes    int64           `json:"content_total_bytes"`
	ContentReceivedBytes int64           `json:"content_received_bytes"`
	CreatedAt            int64           `json:"created_at"`
	DeliveredAt          int64           `json:"delivered_at"`
	AckDeadlineAt        int64           `json:"ack_deadline_at"`
	AckedAt              int64           `json:"acked_at"`
	StartedAt            int64           `json:"started_at"`
	FinishedAt           int64           `json:"finished_at"`
	LeaseExpiresAt       int64           `json:"lease_expires_at"`
	ScreenshotPath       string          `json:"screenshot_path"`
}

type jobsListView struct {
	Jobs []jobView `json:"jobs"`
}

type activityReviewView struct {
	ID        int64  `json:"id"`
	TS        int64  `json:"ts"`
	ActorType string `json:"actor_type"`
	ActorID   string `json:"actor_id"`
	Decision  string `json:"decision"`
	Note      string `json:"note"`
}

type activityView struct {
	ID         int64               `json:"id"`
	TS         int64               `json:"ts"`
	ActorType  string              `json:"actor_type"`
	ActorID    string              `json:"actor_id"`
	Action     string              `json:"action"`
	TargetType string              `json:"target_type"`
	TargetID   string              `json:"target_id"`
	Outcome    string              `json:"outcome"`
	RequestID  string              `json:"request_id"`
	Review     *activityReviewView `json:"review"`
}

type activityListView struct {
	Activities   []activityView `json:"activities"`
	Count        int            `json:"count"`
	HasMore      bool           `json:"has_more"`
	NextBeforeID int64          `json:"next_before_id"`
}

type auditEntryView struct {
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	ActorType  string `json:"actor_type"`
	ActorID    string `json:"actor_id"`
	Action     string `json:"action"`
	TargetType string `json:"target_type"`
	TargetID   string `json:"target_id"`
	Outcome    string `json:"outcome"`
	RequestID  string `json:"request_id"`
}

type auditSearchView struct {
	Entries      []auditEntryView `json:"entries"`
	Count        int              `json:"count"`
	HasMore      bool             `json:"has_more"`
	NextBeforeID int64            `json:"next_before_id"`
}

type systemLogView struct {
	ID        string `json:"id"`
	Source    string `json:"source"`
	NodeID    string `json:"node_id"`
	JobID     string `json:"job_id"`
	Stream    string `json:"stream"`
	Message   string `json:"message"`
	CreatedAt int64  `json:"created_at"`
}

type systemLogListView struct {
	Logs  []systemLogView `json:"logs"`
	Count int             `json:"count"`
	Limit int             `json:"limit"`
}

// ---------------------------------------------------------------- overview

// runOverview implements `suzumectl overview`.
func (e *commandEnv) runOverview(args []string) error {
	if len(args) != 0 {
		return usagef("overview takes no arguments")
	}
	if err := e.checkFlags("'overview'", allowedFlags{key: true, keyDir: true}); err != nil {
		return err
	}
	return e.consoleGet("'overview'", consoleclient.PathOverview, nil, renderOverview)
}

func renderOverview(w io.Writer, body []byte) error {
	var ov consoleOverview
	if err := consoleclient.DecodeJSON(body, &ov); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("Overview\n")
	fmt.Fprintf(&b, "  threads: %d\n", ov.Threads)
	fmt.Fprintf(&b, "  posts: %d\n", ov.Posts)
	fmt.Fprintf(&b, "  mail: %d\n", ov.Mail)
	fmt.Fprintf(&b, "  attachments: %d\n", ov.Attachments)
	fmt.Fprintf(&b, "  events: %d\n", ov.Events)
	writeField(&b, "schema", ov.Schema)
	writeField(&b, "schema_version", ov.SchemaVersion)
	return writeBuilder(w, &b)
}

// ---------------------------------------------------------------- nodes

// runNodes implements `suzumectl nodes list|get`.
func (e *commandEnv) runNodes(args []string) error {
	if len(args) == 0 {
		return usagef("nodes requires a subcommand: nodes list|get")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usagef("nodes list takes no arguments")
		}
		return e.nodesList()
	case "get":
		if len(args) != 2 {
			return usagef("nodes get requires exactly one <node-id>")
		}
		return e.nodesGet(args[1])
	default:
		return usagef("unknown nodes subcommand %q (available: list, get)", args[0])
	}
}

func (e *commandEnv) nodesList() error {
	if err := e.checkFlags("'nodes list'", allowedFlags{key: true, keyDir: true, all: true, groupID: true}); err != nil {
		return err
	}
	q := url.Values{}
	if e.opts.all {
		q.Set("all", "1")
	}
	if err := setTextQuery(q, "group-id", "group_id", e.opts.groupID); err != nil {
		return err
	}
	return e.consoleGet("'nodes list'", consoleclient.PathNodes, q, renderNodesList)
}

func (e *commandEnv) nodesGet(id string) error {
	if err := e.checkFlags("'nodes get'", allowedFlags{key: true, keyDir: true}); err != nil {
		return err
	}
	if err := validateResourceID("node-id", id); err != nil {
		return err
	}
	path, err := consoleclient.SegmentPath(consoleclient.PathNodes, id)
	if err != nil {
		return err
	}
	return e.consoleGet("'nodes get'", path, nil, renderNodeDetail)
}

func renderNodesList(w io.Writer, body []byte) error {
	var nodes []nodeView
	if err := consoleclient.DecodeJSON(body, &nodes); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Nodes (%d):\n", len(nodes)); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if len(nodes) == 0 {
		_, err := io.WriteString(w, "  (none)\n")
		return err
	}
	rows := make([][]string, 0, len(nodes))
	for _, n := range nodes {
		rows = append(rows, []string{
			valOrDash(n.NodeID),
			valOrDash(n.Name),
			valOrDash(n.Platform),
			valOrDash(n.Software),
			valOrDash(n.Protocol),
			valOrDash(n.GroupID),
			valOrDash(n.Status),
			valOrDash(n.ConnectionState),
			formatUnixTime(n.LastHeartbeatAt),
			formatUnixTime(n.PairedAt),
			valOrDash(n.Sign),
		})
	}
	return writeTable(w, []string{"NODE_ID", "NAME", "PLATFORM", "SOFTWARE", "PROTOCOL", "GROUP_ID", "STATUS", "CONNECTION_STATE", "LAST_HEARTBEAT_AT", "PAIRED_AT", "SIGN"}, rows)
}

func renderNodeDetail(w io.Writer, body []byte) error {
	var n nodeView
	if err := consoleclient.DecodeJSON(body, &n); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("Node\n")
	writeField(&b, "node_id", n.NodeID)
	writeField(&b, "name", n.Name)
	writeField(&b, "platform", n.Platform)
	writeField(&b, "software", n.Software)
	writeField(&b, "protocol", n.Protocol)
	writeField(&b, "manifest_hash", n.ManifestHash)
	writeField(&b, "group_id", n.GroupID)
	writeField(&b, "status", n.Status)
	writeField(&b, "connection_state", n.ConnectionState)
	writeTimeField(&b, "last_heartbeat_at", n.LastHeartbeatAt)
	writeTimeField(&b, "paired_at", n.PairedAt)
	writeField(&b, "approved_by", n.ApprovedBy)
	writeField(&b, "sign", n.Sign)
	writeTimeField(&b, "sign_expires_at", n.SignExpiresAt)
	return writeBuilder(w, &b)
}

// ---------------------------------------------------------------- pairing

// runPairing implements `suzumectl pairing list|approve|deny`.
func (e *commandEnv) runPairing(args []string) error {
	if len(args) == 0 {
		return usagef("pairing requires a subcommand: pairing list|approve|deny")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usagef("pairing list takes no arguments")
		}
		return e.pairingList()
	case "approve":
		if len(args) != 2 {
			return usagef("pairing approve requires exactly one <id> (and --code <code>)")
		}
		return e.pairingDecision("approve", args[1])
	case "deny":
		if len(args) != 2 {
			return usagef("pairing deny requires exactly one <id>")
		}
		return e.pairingDecision("deny", args[1])
	default:
		return usagef("unknown pairing subcommand %q (available: list, approve, deny)", args[0])
	}
}

func (e *commandEnv) pairingList() error {
	if err := e.checkFlags("'pairing list'", allowedFlags{key: true, keyDir: true, status: true}); err != nil {
		return err
	}
	q := url.Values{}
	if err := setTextQuery(q, "status", "status", e.opts.status); err != nil {
		return err
	}
	return e.consoleGet("'pairing list'", consoleclient.PathNodePairings, q, renderPairingsList)
}

func (e *commandEnv) pairingDecision(decision, id string) error {
	cmd := fmt.Sprintf("'pairing %s'", decision)
	allowed := allowedFlags{key: true, keyDir: true}
	if decision == "approve" {
		allowed.code = true
	}
	if err := e.checkFlags(cmd, allowed); err != nil {
		return err
	}
	if err := validateResourceID("pairing id", id); err != nil {
		return err
	}
	payload := pairingDecisionRequest{Decision: decision}
	heading := "Pairing denied"
	if decision == "approve" {
		heading = "Pairing approved"
		if strings.TrimSpace(e.opts.code) == "" {
			return usagef("pairing approve requires --code <code> (8-character confirmation code)")
		}
		if err := validatePairingCode(e.opts.code); err != nil {
			return err
		}
		payload.Code = strings.TrimSpace(e.opts.code)
	}
	path, err := consoleclient.SegmentActionPath(consoleclient.PathNodePairings, id, "decision")
	if err != nil {
		return err
	}
	return e.consolePost(cmd, path, payload, func(w io.Writer, body []byte) error {
		var v pairingView
		if derr := consoleclient.DecodeJSON(body, &v); derr != nil {
			return derr
		}
		return writePairingView(w, heading, v)
	})
}

func renderPairingsList(w io.Writer, body []byte) error {
	var list []pairingView
	if err := consoleclient.DecodeJSON(body, &list); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Pairing requests (%d):\n", len(list)); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if len(list) == 0 {
		_, err := io.WriteString(w, "  (none)\n")
		return err
	}
	rows := make([][]string, 0, len(list))
	for _, p := range list {
		rows = append(rows, []string{
			valOrDash(p.PairingID),
			valOrDash(p.Status),
			valOrDash(p.Name),
			valOrDash(p.Platform),
			valOrDash(p.Software),
			valOrDash(p.Host),
			valOrDash(p.NodeID),
			fmt.Sprintf("%d", p.Mismatches),
			fmt.Sprintf("%t", p.HasKey),
			formatUnixTime(p.CreatedAt),
			formatUnixTime(p.ExpiresAt),
		})
	}
	return writeTable(w, []string{"PAIRING_ID", "STATUS", "NAME", "PLATFORM", "SOFTWARE", "HOST", "NODE_ID", "MISMATCHES", "HAS_NODE_KEY", "CREATED_AT", "EXPIRES_AT"}, rows)
}

func writePairingView(w io.Writer, heading string, p pairingView) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", heading)
	writeField(&b, "pairing_id", p.PairingID)
	writeField(&b, "status", p.Status)
	writeField(&b, "name", p.Name)
	writeField(&b, "platform", p.Platform)
	writeField(&b, "software", p.Software)
	writeField(&b, "host", p.Host)
	writeField(&b, "tags", strings.Join(p.Tags, ", "))
	writeField(&b, "node_id", p.NodeID)
	fmt.Fprintf(&b, "  mismatches: %d\n", p.Mismatches)
	fmt.Fprintf(&b, "  has_node_key: %t\n", p.HasKey)
	writeTimeField(&b, "created_at", p.CreatedAt)
	writeTimeField(&b, "expires_at", p.ExpiresAt)
	writeTimeField(&b, "revealed_at", p.RevealedAt)
	writeTimeField(&b, "decided_at", p.DecidedAt)
	writeField(&b, "decided_by", p.DecidedBy)
	return writeBuilder(w, &b)
}

// ---------------------------------------------------------------- approvals

// runApprovals implements `suzumectl approvals list|get|approve|deny`.
func (e *commandEnv) runApprovals(args []string) error {
	if len(args) == 0 {
		return usagef("approvals requires a subcommand: approvals list|get|approve|deny")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usagef("approvals list takes no arguments")
		}
		return e.approvalsList()
	case "get":
		if len(args) != 2 {
			return usagef("approvals get requires exactly one <id>")
		}
		return e.approvalsGet(args[1])
	case "approve":
		if len(args) != 2 {
			return usagef("approvals approve requires exactly one <id>")
		}
		return e.approvalsDecision("approve", args[1])
	case "deny":
		if len(args) != 2 {
			return usagef("approvals deny requires exactly one <id>")
		}
		return e.approvalsDecision("deny", args[1])
	default:
		return usagef("unknown approvals subcommand %q (available: list, get, approve, deny)", args[0])
	}
}

func (e *commandEnv) approvalsList() error {
	if err := e.checkFlags("'approvals list'", allowedFlags{key: true, keyDir: true, status: true}); err != nil {
		return err
	}
	q := url.Values{}
	if err := setTextQuery(q, "status", "status", e.opts.status); err != nil {
		return err
	}
	return e.consoleGet("'approvals list'", consoleclient.PathApprovals, q, renderApprovalsList)
}

func (e *commandEnv) approvalsGet(id string) error {
	if err := e.checkFlags("'approvals get'", allowedFlags{key: true, keyDir: true}); err != nil {
		return err
	}
	if err := validateResourceID("approval id", id); err != nil {
		return err
	}
	path, err := consoleclient.SegmentPath(consoleclient.PathApprovals, id)
	if err != nil {
		return err
	}
	return e.consoleGet("'approvals get'", path, nil, func(w io.Writer, body []byte) error {
		var v approvalView
		if derr := consoleclient.DecodeJSON(body, &v); derr != nil {
			return derr
		}
		return writeApprovalView(w, "Approval", v)
	})
}

func (e *commandEnv) approvalsDecision(decision, id string) error {
	cmd := fmt.Sprintf("'approvals %s'", decision)
	if err := e.checkFlags(cmd, allowedFlags{key: true, keyDir: true, reason: true}); err != nil {
		return err
	}
	if err := validateResourceID("approval id", id); err != nil {
		return err
	}
	payload := approvalDecisionRequest{Decision: decision}
	if e.opts.reason != "" {
		reason, err := validateReason(e.opts.reason)
		if err != nil {
			return err
		}
		payload.Reason = reason
	}
	path, err := consoleclient.SegmentActionPath(consoleclient.PathApprovals, id, "decision")
	if err != nil {
		return err
	}
	heading := "Approval denied"
	if decision == "approve" {
		heading = "Approval approved"
	}
	return e.consolePost(cmd, path, payload, func(w io.Writer, body []byte) error {
		var v approvalView
		if derr := consoleclient.DecodeJSON(body, &v); derr != nil {
			return derr
		}
		return writeApprovalView(w, heading, v)
	})
}

func renderApprovalsList(w io.Writer, body []byte) error {
	var list []approvalView
	if err := consoleclient.DecodeJSON(body, &list); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Approvals (%d):\n", len(list)); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if len(list) == 0 {
		_, err := io.WriteString(w, "  (none)\n")
		return err
	}
	rows := make([][]string, 0, len(list))
	for _, a := range list {
		rows = append(rows, []string{
			valOrDash(a.ID),
			valOrDash(a.Status),
			valOrDash(a.Kind),
			valOrDash(a.PrincipalID),
			valOrDash(a.NodeID),
			valOrDash(a.Operation),
			formatUnixTime(a.CreatedAt),
			formatUnixTime(a.ExpiresAt),
		})
	}
	return writeTable(w, []string{"ID", "STATUS", "KIND", "PRINCIPAL_ID", "NODE_ID", "OPERATION", "CREATED_AT", "EXPIRES_AT"}, rows)
}

func writeApprovalView(w io.Writer, heading string, a approvalView) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", heading)
	writeField(&b, "id", a.ID)
	writeField(&b, "principal_id", a.PrincipalID)
	writeField(&b, "kind", a.Kind)
	writeField(&b, "node_id", a.NodeID)
	writeField(&b, "operation", a.Operation)
	writeField(&b, "status", a.Status)
	writeField(&b, "request_hash", a.RequestHash)
	writeTimeField(&b, "created_at", a.CreatedAt)
	writeTimeField(&b, "expires_at", a.ExpiresAt)
	writeTimeField(&b, "decided_at", a.DecidedAt)
	writeField(&b, "decided_by", a.DecidedBy)
	writeField(&b, "decision_reason", a.DecisionReason)
	writeTimeField(&b, "consumed_at", a.ConsumedAt)
	if req := compactJSON(a.Request); req != "" {
		writeField(&b, "request", req)
	}
	return writeBuilder(w, &b)
}

// ---------------------------------------------------------------- jobs

// runJobs implements `suzumectl jobs list|get`.
func (e *commandEnv) runJobs(args []string) error {
	if len(args) == 0 {
		return usagef("jobs requires a subcommand: jobs list|get")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usagef("jobs list takes no arguments")
		}
		return e.jobsList()
	case "get":
		if len(args) != 2 {
			return usagef("jobs get requires exactly one <id>")
		}
		return e.jobsGet(args[1])
	default:
		return usagef("unknown jobs subcommand %q (available: list, get)", args[0])
	}
}

func (e *commandEnv) jobsList() error {
	if err := e.checkFlags("'jobs list'", allowedFlags{key: true, keyDir: true, limit: true, state: true, nodeID: true, principalID: true}); err != nil {
		return err
	}
	q := url.Values{}
	if err := setLimitQuery(q, "limit", e.opts.limit, 500); err != nil {
		return err
	}
	if err := setTextQuery(q, "state", "state", e.opts.state); err != nil {
		return err
	}
	if err := setTextQuery(q, "node-id", "node_id", e.opts.nodeID); err != nil {
		return err
	}
	if err := setTextQuery(q, "principal-id", "principal_id", e.opts.principalID); err != nil {
		return err
	}
	return e.consoleGet("'jobs list'", consoleclient.PathJobs, q, renderJobsList)
}

func (e *commandEnv) jobsGet(id string) error {
	if err := e.checkFlags("'jobs get'", allowedFlags{key: true, keyDir: true}); err != nil {
		return err
	}
	if err := validateResourceID("job id", id); err != nil {
		return err
	}
	path, err := consoleclient.SegmentPath(consoleclient.PathJobs, id)
	if err != nil {
		return err
	}
	return e.consoleGet("'jobs get'", path, nil, renderJobDetail)
}

func renderJobsList(w io.Writer, body []byte) error {
	var list jobsListView
	if err := consoleclient.DecodeJSON(body, &list); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Jobs (%d):\n", len(list.Jobs)); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if len(list.Jobs) == 0 {
		_, err := io.WriteString(w, "  (none)\n")
		return err
	}
	rows := make([][]string, 0, len(list.Jobs))
	for _, j := range list.Jobs {
		rows = append(rows, []string{
			valOrDash(j.ID),
			valOrDash(j.State),
			valOrDash(j.Operation),
			valOrDash(j.NodeID),
			valOrDash(j.PrincipalID),
			formatUnixTime(j.CreatedAt),
		})
	}
	return writeTable(w, []string{"ID", "STATE", "OPERATION", "NODE_ID", "PRINCIPAL_ID", "CREATED_AT"}, rows)
}

func renderJobDetail(w io.Writer, body []byte) error {
	var j jobView
	if err := consoleclient.DecodeJSON(body, &j); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("Job\n")
	writeField(&b, "id", j.ID)
	writeField(&b, "principal_id", j.PrincipalID)
	writeField(&b, "node_id", j.NodeID)
	if j.TargetID != nil {
		writeField(&b, "target_id", *j.TargetID)
	} else {
		writeField(&b, "target_id", "")
	}
	writeField(&b, "operation", j.Operation)
	writeField(&b, "operation_hash", j.OperationHash)
	writeField(&b, "state", j.State)
	fmt.Fprintf(&b, "  live: %t\n", j.Live)
	writeField(&b, "approval_id", j.ApprovalID)
	writeField(&b, "result_state", j.ResultState)
	writeField(&b, "error_code", j.ErrorCode)
	writeTimeField(&b, "created_at", j.CreatedAt)
	writeTimeField(&b, "delivered_at", j.DeliveredAt)
	writeTimeField(&b, "ack_deadline_at", j.AckDeadlineAt)
	writeTimeField(&b, "acked_at", j.AckedAt)
	writeTimeField(&b, "started_at", j.StartedAt)
	writeTimeField(&b, "finished_at", j.FinishedAt)
	writeTimeField(&b, "lease_expires_at", j.LeaseExpiresAt)
	fmt.Fprintf(&b, "  frame_count: %d\n", j.FrameCount)
	fmt.Fprintf(&b, "  event_count: %d\n", j.EventCount)
	fmt.Fprintf(&b, "  events_bytes: %d\n", j.EventsBytes)
	fmt.Fprintf(&b, "  content_total_bytes: %d\n", j.ContentTotalBytes)
	fmt.Fprintf(&b, "  content_received_bytes: %d\n", j.ContentReceivedBytes)
	writeField(&b, "screenshot_path", j.ScreenshotPath)
	if args := compactJSON(j.Args); args != "" {
		writeField(&b, "args", args)
	}
	if res := compactJSON(j.Result); res != "" {
		writeField(&b, "result", res)
	}
	return writeBuilder(w, &b)
}

// ---------------------------------------------------------------- activity / audit / logs

// runActivity implements `suzumectl activity list`.
func (e *commandEnv) runActivity(args []string) error {
	if len(args) == 0 {
		return usagef("activity requires a subcommand: activity list")
	}
	if args[0] != "list" {
		return usagef("unknown activity subcommand %q (available: list)", args[0])
	}
	if len(args) != 1 {
		return usagef("activity list takes no arguments")
	}
	if err := e.checkFlags("'activity list'", allowedFlags{
		key: true, keyDir: true, actorID: true, action: true, outcome: true,
		since: true, until: true, beforeID: true, limit: true,
	}); err != nil {
		return err
	}
	q := url.Values{}
	if err := setIntQuery(q, "since", "since", e.opts.since); err != nil {
		return err
	}
	if err := setIntQuery(q, "until", "until", e.opts.until); err != nil {
		return err
	}
	if err := setIntQuery(q, "before-id", "before_id", e.opts.beforeID); err != nil {
		return err
	}
	if err := setLimitQuery(q, "limit", e.opts.limit, 500); err != nil {
		return err
	}
	for _, f := range []struct{ flag, param, value string }{
		{"actor-id", "actor_id", e.opts.actorID},
		{"action", "action", e.opts.action},
		{"outcome", "outcome", e.opts.outcome},
	} {
		if err := setTextQuery(q, f.flag, f.param, f.value); err != nil {
			return err
		}
	}
	return e.consoleGet("'activity list'", consoleclient.PathActivity, q, renderActivityList)
}

func renderActivityList(w io.Writer, body []byte) error {
	var list activityListView
	if err := consoleclient.DecodeJSON(body, &list); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "AI activity (count: %d, has_more: %t):\n", list.Count, list.HasMore)
	if list.NextBeforeID > 0 {
		fmt.Fprintf(&b, "  next_before_id: %d\n", list.NextBeforeID)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if len(list.Activities) == 0 {
		_, err := io.WriteString(w, "  (none)\n")
		return err
	}
	rows := make([][]string, 0, len(list.Activities))
	for _, a := range list.Activities {
		review := "-"
		if a.Review != nil {
			review = valOrDash(a.Review.Decision)
		}
		rows = append(rows, []string{
			fmt.Sprintf("%d", a.ID),
			formatUnixTime(a.TS),
			valOrDash(a.ActorType),
			valOrDash(a.ActorID),
			valOrDash(a.Action),
			valOrDash(a.TargetType),
			valOrDash(a.TargetID),
			valOrDash(a.Outcome),
			review,
		})
	}
	return writeTable(w, []string{"ID", "TS", "ACTOR_TYPE", "ACTOR_ID", "ACTION", "TARGET_TYPE", "TARGET_ID", "OUTCOME", "REVIEW"}, rows)
}

// runAudit implements `suzumectl audit list`.
func (e *commandEnv) runAudit(args []string) error {
	if len(args) == 0 {
		return usagef("audit requires a subcommand: audit list")
	}
	if args[0] != "list" {
		return usagef("unknown audit subcommand %q (available: list)", args[0])
	}
	if len(args) != 1 {
		return usagef("audit list takes no arguments")
	}
	if err := e.checkFlags("'audit list'", allowedFlags{
		key: true, keyDir: true, actorType: true, actorID: true, action: true,
		targetType: true, targetID: true, outcome: true, requestID: true,
		since: true, until: true, beforeID: true, limit: true,
	}); err != nil {
		return err
	}
	q := url.Values{}
	if err := setIntQuery(q, "since", "since", e.opts.since); err != nil {
		return err
	}
	if err := setIntQuery(q, "until", "until", e.opts.until); err != nil {
		return err
	}
	if err := setIntQuery(q, "before-id", "before_id", e.opts.beforeID); err != nil {
		return err
	}
	if err := setLimitQuery(q, "limit", e.opts.limit, 500); err != nil {
		return err
	}
	for _, f := range []struct{ flag, param, value string }{
		{"actor-type", "actor_type", e.opts.actorType},
		{"actor-id", "actor_id", e.opts.actorID},
		{"action", "action", e.opts.action},
		{"target-type", "target_type", e.opts.targetType},
		{"target-id", "target_id", e.opts.targetID},
		{"outcome", "outcome", e.opts.outcome},
		{"request-id", "request_id", e.opts.requestID},
	} {
		if err := setTextQuery(q, f.flag, f.param, f.value); err != nil {
			return err
		}
	}
	return e.consoleGet("'audit list'", consoleclient.PathAudit, q, renderAuditList)
}

func renderAuditList(w io.Writer, body []byte) error {
	var list auditSearchView
	if err := consoleclient.DecodeJSON(body, &list); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Audit log (count: %d, has_more: %t):\n", list.Count, list.HasMore)
	if list.NextBeforeID > 0 {
		fmt.Fprintf(&b, "  next_before_id: %d\n", list.NextBeforeID)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if len(list.Entries) == 0 {
		_, err := io.WriteString(w, "  (none)\n")
		return err
	}
	rows := make([][]string, 0, len(list.Entries))
	for _, a := range list.Entries {
		rows = append(rows, []string{
			fmt.Sprintf("%d", a.ID),
			formatUnixTime(a.TS),
			valOrDash(a.ActorType),
			valOrDash(a.ActorID),
			valOrDash(a.Action),
			valOrDash(a.TargetType),
			valOrDash(a.TargetID),
			valOrDash(a.Outcome),
			valOrDash(a.RequestID),
		})
	}
	return writeTable(w, []string{"ID", "TS", "ACTOR_TYPE", "ACTOR_ID", "ACTION", "TARGET_TYPE", "TARGET_ID", "OUTCOME", "REQUEST_ID"}, rows)
}

// runLogs implements `suzumectl logs tail`.
func (e *commandEnv) runLogs(args []string) error {
	if len(args) == 0 {
		return usagef("logs requires a subcommand: logs tail")
	}
	if args[0] != "tail" {
		return usagef("unknown logs subcommand %q (available: tail)", args[0])
	}
	if len(args) != 1 {
		return usagef("logs tail takes no arguments")
	}
	if err := e.checkFlags("'logs tail'", allowedFlags{
		key: true, keyDir: true, source: true, nodeID: true, jobID: true,
		since: true, until: true, limit: true,
	}); err != nil {
		return err
	}
	q := url.Values{}
	if err := setIntQuery(q, "since", "since", e.opts.since); err != nil {
		return err
	}
	if err := setIntQuery(q, "until", "until", e.opts.until); err != nil {
		return err
	}
	if err := setLimitQuery(q, "limit", e.opts.limit, 0); err != nil {
		return err
	}
	for _, f := range []struct{ flag, param, value string }{
		{"source", "source", e.opts.source},
		{"node-id", "node_id", e.opts.nodeID},
		{"job-id", "job_id", e.opts.jobID},
	} {
		if err := setTextQuery(q, f.flag, f.param, f.value); err != nil {
			return err
		}
	}
	return e.consoleGet("'logs tail'", consoleclient.PathLogs, q, renderLogsTail)
}

func renderLogsTail(w io.Writer, body []byte) error {
	var list systemLogListView
	if err := consoleclient.DecodeJSON(body, &list); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "System logs (count: %d, limit: %d):\n", list.Count, list.Limit); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if len(list.Logs) == 0 {
		_, err := io.WriteString(w, "  (none)\n")
		return err
	}
	rows := make([][]string, 0, len(list.Logs))
	for _, l := range list.Logs {
		rows = append(rows, []string{
			formatUnixTime(l.CreatedAt),
			valOrDash(l.Source),
			valOrDash(l.NodeID),
			valOrDash(l.JobID),
			valOrDash(l.Stream),
			valOrDash(l.Message),
		})
	}
	return writeTable(w, []string{"CREATED_AT", "SOURCE", "NODE_ID", "JOB_ID", "STREAM", "MESSAGE"}, rows)
}

// ---------------------------------------------------------------- output helpers

// valOrDash escapes s for terminal output, showing "-" when empty.
func valOrDash(s string) string {
	return escapeControl(dashIfEmpty(s))
}

// writeField writes one escaped "  label: value" line; empty values show "-".
func writeField(b *strings.Builder, label, value string) {
	fmt.Fprintf(b, "  %s: %s\n", label, valOrDash(value))
}

// writeTimeField writes a Unix timestamp field in RFC 3339 UTC ("-" for 0).
func writeTimeField(b *strings.Builder, label string, sec int64) {
	fmt.Fprintf(b, "  %s: %s\n", label, formatUnixTime(sec))
}

func writeBuilder(w io.Writer, b *strings.Builder) error {
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// writeTable renders a tabwriter table whose cells are already escaped.
func writeTable(w io.Writer, header []string, rows [][]string) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, strings.Join(header, "\t")); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	for _, row := range rows {
		if _, err := fmt.Fprintln(tw, strings.Join(row, "\t")); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// compactJSON renders a JSON value on one line; empty or invalid input yields
// "".
func compactJSON(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		return ""
	}
	return buf.String()
}

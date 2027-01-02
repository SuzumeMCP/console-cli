package consoleclient

import (
	"context"
	stderrors "errors"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Console API resource paths verified against SuzumeMCP/server
// docs/openapi-console.yaml and internal/entry/console route registration:
//
//	GET    /console/v0/overview
//	GET    /console/v0/nodes                         (?all, ?group_id)
//	GET    /console/v0/nodes/{id}
//	GET    /console/v0/nodes/pairings                (?status)
//	POST   /console/v0/nodes/pairings/{id}/decision  {decision, code?}
//	GET    /console/v0/approvals                     (?status)
//	GET    /console/v0/approvals/{id}
//	POST   /console/v0/approvals/{id}/decision       {decision, reason?}
//	GET    /console/v0/jobs                          (?limit, ?state, ?node_id, ?principal_id)
//	GET    /console/v0/jobs/{id}
//	GET    /console/v0/activity                      (?actor_id, ?action, ?outcome, ?since, ?until, ?before_id, ?limit)
//	GET    /console/v0/audit                         (?actor_type, ?actor_id, ?action, ?target_type, ?target_id, ?outcome, ?request_id, ?since, ?until, ?before_id, ?limit)
//	GET    /console/v0/logs                          (?source, ?node_id, ?job_id, ?since, ?until, ?limit)
//	POST   /console/v0/auth/credentials/{id}/disable (X-Suzume-Reauth admin.credential.manage, target_id={id})
//	DELETE /console/v0/auth/credentials/{id}         (X-Suzume-Reauth admin.credential.manage, target_id={id})
const (
	PathOverview     = "/console/v0/overview"
	PathNodes        = "/console/v0/nodes"
	PathNodePairings = "/console/v0/nodes/pairings"
	PathApprovals    = "/console/v0/approvals"
	PathJobs         = "/console/v0/jobs"
	PathActivity     = "/console/v0/activity"
	PathAudit        = "/console/v0/audit"
	PathLogs         = "/console/v0/logs"

	// ScopeAdminCredentialManage is the single-use reauth scope required by
	// credential disable/delete (target_id = credential {id}).
	ScopeAdminCredentialManage = "admin.credential.manage"

	// MaxPathIDBytes is the maximum accepted resource id length (mirrors the
	// server's client id / resource id bound).
	MaxPathIDBytes = 256
)

// ValidatePathID rejects resource identifiers that must never be placed in a
// URL path before anything is sent: empty, over-long, path traversal (".."),
// path separators and control characters. The rejected value is never echoed
// in the error.
func ValidatePathID(id string) error {
	if id == "" {
		return stderrors.New("resource id is required")
	}
	if len(id) > MaxPathIDBytes {
		return stderrors.New("resource id is too long")
	}
	if id == "." || strings.Contains(id, "..") {
		return stderrors.New("resource id must not be a dot segment or contain '..'")
	}
	if !utf8.ValidString(id) {
		return stderrors.New("resource id is not valid UTF-8")
	}
	for _, r := range id {
		if r == '/' || r == '\\' {
			return stderrors.New("resource id contains a forbidden character")
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.IsControl(r) {
			return stderrors.New("resource id contains a control character")
		}
	}
	return nil
}

// SegmentPath appends one validated, url.PathEscape'd resource id to base
// (for example /console/v0/nodes/{id}).
func SegmentPath(base, id string) (string, error) {
	if !strings.HasPrefix(base, "/") {
		return "", stderrors.New("console path must start with '/'")
	}
	if err := ValidatePathID(id); err != nil {
		return "", err
	}
	return strings.TrimRight(base, "/") + "/" + url.PathEscape(id), nil
}

// SegmentActionPath appends one validated, url.PathEscape'd resource id and a
// fixed action segment to base (for example .../credentials/{id}/disable).
func SegmentActionPath(base, id, action string) (string, error) {
	p, err := SegmentPath(base, id)
	if err != nil {
		return "", err
	}
	if action == "" || strings.ContainsAny(action, "/\\?#") {
		return "", stderrors.New("invalid console action path segment")
	}
	return p + "/" + action, nil
}

// Delete sends a signed DELETE request to path.
func (c *Client) Delete(ctx context.Context, path string, query url.Values, extra http.Header) (*Response, error) {
	return c.DoJSON(ctx, http.MethodDelete, path, query, nil, extra)
}

// DisableCredential disables credential id via
// POST /console/v0/auth/credentials/{id}/disable with a single-use
// admin.credential.manage reauth token bound to target_id = id.
func (c *Client) DisableCredential(ctx context.Context, id, reauthToken string) (*Response, error) {
	path, err := SegmentActionPath(PathCredentials, id, "disable")
	if err != nil {
		return nil, err
	}
	return c.credentialReauthRequest(ctx, http.MethodPost, path, reauthToken)
}

// DeleteCredential deletes credential id via
// DELETE /console/v0/auth/credentials/{id} with a single-use
// admin.credential.manage reauth token bound to target_id = id.
func (c *Client) DeleteCredential(ctx context.Context, id, reauthToken string) (*Response, error) {
	path, err := SegmentPath(PathCredentials, id)
	if err != nil {
		return nil, err
	}
	return c.credentialReauthRequest(ctx, http.MethodDelete, path, reauthToken)
}

func (c *Client) credentialReauthRequest(ctx context.Context, method, path, reauthToken string) (*Response, error) {
	if strings.TrimSpace(reauthToken) == "" {
		return nil, stderrors.New("reauth token is required")
	}
	extra := http.Header{}
	extra.Set(ReauthHeaderName, reauthToken)
	return c.DoJSON(ctx, method, path, nil, nil, extra)
}

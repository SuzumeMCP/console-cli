package main

import (
	"strings"
)

// validateOAuthCode accepts exactly 8 ASCII digits, matching the server's
// `^[0-9]{8}$` rule. The value is never echoed back (approval codes are
// single-use secrets and are never written to logs or audit detail).
func validateOAuthCode(code string) error {
	if len(code) != 8 {
		return usagef("invalid OAuth code: must be exactly 8 digits (0-9)")
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return usagef("invalid OAuth code: must be exactly 8 digits (0-9)")
		}
	}
	return nil
}

// validatePrincipalID rejects empty, over-long and control-character
// principal ids. The value is not echoed in error messages.
func validatePrincipalID(id string) error {
	if strings.TrimSpace(id) == "" {
		return usagef("principal id is required: pass --principal <id> or a positional <principal_id>")
	}
	if len(id) > 256 {
		return usagef("principal id is too long (max 256 bytes)")
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return usagef("principal id contains a control character")
		}
	}
	return nil
}

// validateClientID mirrors the server's validClientID rule for client ids
// taken from the URL path: non-empty, at most 256 bytes, no "..", and no
// control characters, '/' or '\'. The value is not echoed in error messages.
func validateClientID(id string) error {
	if id == "" {
		return usagef("client_id is required: oauth dcr approve|deny <client_id>")
	}
	if len(id) > 256 {
		return usagef("client_id is too long (max 256 bytes)")
	}
	if strings.Contains(id, "..") {
		return usagef("client_id must not contain '..'")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x20 || c == 0x7f || c == '/' || c == '\\' {
			return usagef("client_id contains a forbidden character (control characters, slashes and backslashes are not allowed)")
		}
	}
	return nil
}

// validateReason checks an optional decision reason: at most 1000 bytes (the
// server limit) and no control characters.
func validateReason(reason string) (string, error) {
	if reason == "" {
		return "", nil
	}
	if len(reason) > 1000 {
		return "", usagef("reason is too long (max 1000 bytes)")
	}
	for i := 0; i < len(reason); i++ {
		if reason[i] < 0x20 || reason[i] == 0x7f {
			return "", usagef("reason contains a control character")
		}
	}
	return reason, nil
}

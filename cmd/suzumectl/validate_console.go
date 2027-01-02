package main

import (
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SuzumeMCP/console-cli/internal/consoleclient"
)

// validateResourceID rejects resource identifiers that must never be put in a
// URL path (empty, '..', '/', '\', control characters, over-long) before any
// request is built. The rejected value is not echoed in the error message.
func validateResourceID(name, id string) error {
	if err := consoleclient.ValidatePathID(id); err != nil {
		return usagef("invalid %s: %s", name, err.Error())
	}
	return nil
}

// pairingCrockfordAlphabet mirrors the server's Crockford Base32 confirmation
// code alphabet (SuzumeMCP/server internal/nodes/pairing.go).
const pairingCrockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// normalizePairingCode mirrors nodes.NormalizeConfirmationCode: uppercase,
// strip hyphens/whitespace, map I/L to 1 and O to 0, and require exactly 8
// Crockford Base32 characters.
func normalizePairingCode(in string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(in)) {
		switch r {
		case '-', ' ', '\t':
			continue
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		if !strings.ContainsRune(pairingCrockfordAlphabet, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	if b.Len() != 8 {
		return "", false
	}
	return b.String(), true
}

// validatePairingCode checks a pairing confirmation code without echoing it.
func validatePairingCode(code string) error {
	if _, ok := normalizePairingCode(code); !ok {
		return usagef("invalid --code: a pairing confirmation code must be 8 Crockford Base32 characters (hyphens and spaces allowed)")
	}
	return nil
}

// validateQueryText check an optional text query filter: non-empty values are
// limited to 256 bytes (the server filter bound) and must not carry control
// characters. The value is not echoed in the error message.
func validateQueryText(flag, value string) error {
	if value == "" {
		return nil
	}
	if !utf8.ValidString(value) {
		return usagef("--%s is not valid UTF-8", flag)
	}
	if len(value) > 256 {
		return usagef("--%s is too long (max 256 bytes)", flag)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return usagef("--%s contains a control character", flag)
		}
	}
	return nil
}

// normalizeNonNegativeInt validates an optional non-negative Unix time or
// cursor flag and returns its canonical decimal form ("" when unset).
func normalizeNonNegativeInt(flag, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return "", usagef("invalid --%s: must be a non-negative integer", flag)
	}
	return strconv.FormatInt(n, 10), nil
}

// normalizeLimit validates an optional page size flag. max <= 0 means there is
// no upper bound (logs tail is clamped to 500 by the server itself).
func normalizeLimit(flag, raw string, max int64) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || (max > 0 && int64(n) > max) {
		if max > 0 {
			return "", usagef("invalid --%s: must be an integer 1..%d", flag, max)
		}
		return "", usagef("invalid --%s: must be a positive integer", flag)
	}
	return strconv.Itoa(n), nil
}

// setTextQuery validates value and, when non-empty after trimming, adds it to
// q under param.
func setTextQuery(q url.Values, flag, param, value string) error {
	if value == "" {
		return nil
	}
	if err := validateQueryText(flag, value); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	q.Set(param, trimmed)
	return nil
}

// setIntQuery validates an optional non-negative integer flag and adds it to
// q under param.
func setIntQuery(q url.Values, flag, param, raw string) error {
	v, err := normalizeNonNegativeInt(flag, raw)
	if err != nil || v == "" {
		return err
	}
	q.Set(param, v)
	return nil
}

// setLimitQuery validates an optional limit flag and adds it to q under
// "limit".
func setLimitQuery(q url.Values, flag, raw string, max int64) error {
	v, err := normalizeLimit(flag, raw, max)
	if err != nil || v == "" {
		return err
	}
	q.Set("limit", v)
	return nil
}

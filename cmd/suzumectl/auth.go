package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/SuzumeMCP/console-cli/internal/consoleclient"
	"github.com/SuzumeMCP/console-cli/internal/devicekey"
)

// runAuth implements `suzumectl auth ...`.
func (e *commandEnv) runAuth(args []string) error {
	if len(args) == 0 {
		return usagef("auth requires a subcommand: auth status")
	}
	switch args[0] {
	case "status":
		if len(args) != 1 {
			return usagef("auth status takes no arguments")
		}
		return e.authStatus()
	default:
		return usagef("unknown auth subcommand %q (available: status)", args[0])
	}
}

// authStatus implements `suzumectl auth status --server <url> --key <name-or-key-id>`.
// It performs a per-request signed GET /console/v0/auth/me and reports the
// authenticated principal, auth_method and signing key_id.
func (e *commandEnv) authStatus() error {
	if err := e.checkFlags("'auth status'", allowedFlags{key: true, keyDir: true}); err != nil {
		return err
	}
	if strings.TrimSpace(e.opts.key) == "" {
		return usagef("--key <name-or-key-id> is required for 'auth status'")
	}
	base, err := consoleclient.NormalizeServerBase(e.opts.server)
	if err != nil {
		return usagef("%s", err.Error())
	}
	dir, err := e.deviceKeyDir()
	if err != nil {
		return err
	}
	key, err := devicekey.Load(dir, e.opts.key)
	if err != nil {
		return keyRefError(err, e.opts.key)
	}
	client, err := consoleclient.New(base, key, consoleclient.Options{})
	if err != nil {
		return err
	}
	defer client.Close()
	resp, err := client.Get(context.Background(), consoleclient.PathMe, nil, nil)
	if err != nil {
		return err
	}
	var me consoleclient.MeResult
	if err := consoleclient.DecodeJSON(resp.Body, &me); err != nil {
		return err
	}
	expected := "device_key_rfc9421"
	if key.Meta.Alg == devicekey.AlgDPoP {
		expected = "device_key_dpop"
	}
	if me.Session.AuthMethod != expected {
		return fmt.Errorf("server reported unexpected auth_method %q (want %s)",
			escapeControl(me.Session.AuthMethod), expected)
	}
	var matched *consoleclient.CredentialView
	if me.Credentials != nil {
		for i := range me.Credentials.DeviceKeys {
			if me.Credentials.DeviceKeys[i].KeyID == key.Meta.KeyID {
				matched = &me.Credentials.DeviceKeys[i]
				break
			}
		}
	}
	if e.json {
		obj, oerr := consoleclient.DecodeJSONObject(resp.Body)
		if oerr != nil {
			return oerr
		}
		obj["key_id"] = key.Meta.KeyID
		data, merr := json.Marshal(obj)
		if merr != nil {
			return fmt.Errorf("encode JSON output: %w", merr)
		}
		return writeSanitizedJSON(e.stdout, data)
	}
	var b strings.Builder
	b.WriteString("Authenticated\n")
	fmt.Fprintf(&b, "  principal: %s (%s)\n",
		escapeControl(me.Principal.ID), escapeControl(dashIfEmpty(me.Principal.Name)))
	fmt.Fprintf(&b, "  auth_method: %s\n", escapeControl(me.Session.AuthMethod))
	fmt.Fprintf(&b, "  key_id: %s\n", escapeControl(key.Meta.KeyID))
	fmt.Fprintf(&b, "  local_key: %s\n", escapeControl(key.Meta.Name))
	if matched != nil {
		fmt.Fprintf(&b, "  device_key_id: %s\n", escapeControl(dashIfEmpty(matched.ID)))
		fmt.Fprintf(&b, "  device_key_status: %s\n", escapeControl(dashIfEmpty(matched.Status)))
		fmt.Fprintf(&b, "  device_key_label: %s\n", escapeControl(dashIfEmpty(matched.Label)))
	} else {
		b.WriteString("  device_key_id: -\n")
	}
	if _, err := io.WriteString(e.stdout, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// runCredentials implements `suzumectl credentials ...`.
func (e *commandEnv) runCredentials(args []string) error {
	if len(args) == 0 {
		return usagef("credentials requires a subcommand: credentials list|revoke|delete")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return usagef("credentials list takes no arguments")
		}
		return e.credentialsList()
	case "revoke":
		if len(args) != 2 {
			return usagef("credentials revoke requires exactly one <id>")
		}
		return e.credentialsAdminAction("revoke", args[1])
	case "delete":
		if len(args) != 2 {
			return usagef("credentials delete requires exactly one <id>")
		}
		return e.credentialsAdminAction("delete", args[1])
	default:
		return usagef("unknown credentials subcommand %q (available: list, revoke, delete)", args[0])
	}
}

// credentialsList implements
// `suzumectl credentials list --server <url> --key <name-or-key-id>`.
// It calls the signed GET /console/v0/auth/credentials endpoint.
func (e *commandEnv) credentialsList() error {
	if err := e.checkFlags("'credentials list'", allowedFlags{key: true, keyDir: true}); err != nil {
		return err
	}
	if strings.TrimSpace(e.opts.key) == "" {
		return usagef("--key <name-or-key-id> is required for 'credentials list'")
	}
	base, err := consoleclient.NormalizeServerBase(e.opts.server)
	if err != nil {
		return usagef("%s", err.Error())
	}
	dir, err := e.deviceKeyDir()
	if err != nil {
		return err
	}
	key, err := devicekey.Load(dir, e.opts.key)
	if err != nil {
		return keyRefError(err, e.opts.key)
	}
	client, err := consoleclient.New(base, key, consoleclient.Options{})
	if err != nil {
		return err
	}
	defer client.Close()
	resp, err := client.Get(context.Background(), consoleclient.PathCredentials, nil, nil)
	if err != nil {
		return err
	}
	if e.json {
		return writeSanitizedJSON(e.stdout, resp.Body)
	}
	var list consoleclient.CredentialList
	if err := consoleclient.DecodeJSON(resp.Body, &list); err != nil {
		return err
	}
	return writeCredentialList(e.stdout, list)
}

func writeCredentialList(w io.Writer, list consoleclient.CredentialList) error {
	var b strings.Builder
	b.WriteString("Console credentials\n\n")
	writeCredentialSection(&b, "WebAuthn", len(list.WebAuthn),
		[]string{"ID", "NAME", "STATUS", "CREATED_AT", "LAST_USED_AT"},
		func() [][]string {
			rows := make([][]string, 0, len(list.WebAuthn))
			for _, c := range list.WebAuthn {
				rows = append(rows, []string{
					escapeControl(dashIfEmpty(c.ID)),
					escapeControl(dashIfEmpty(c.Name)),
					escapeControl(dashIfEmpty(c.Status)),
					formatUnixTime(c.CreatedAt),
					formatLastUsed(c.LastUsedAt),
				})
			}
			return rows
		}())
	writeCredentialSection(&b, "TOTP", len(list.TOTP),
		[]string{"ID", "NAME", "STATUS", "CREATED_AT", "LAST_USED_AT"},
		func() [][]string {
			rows := make([][]string, 0, len(list.TOTP))
			for _, c := range list.TOTP {
				rows = append(rows, []string{
					escapeControl(dashIfEmpty(c.ID)),
					escapeControl(dashIfEmpty(c.Name)),
					escapeControl(dashIfEmpty(c.Status)),
					formatUnixTime(c.CreatedAt),
					formatLastUsed(c.LastUsedAt),
				})
			}
			return rows
		}())
	writeCredentialSection(&b, "Device keys", len(list.DeviceKeys),
		[]string{"ID", "LABEL", "ALG", "KEY_ID", "JKT", "STATUS", "CREATED_AT", "LAST_USED_AT"},
		func() [][]string {
			rows := make([][]string, 0, len(list.DeviceKeys))
			for _, c := range list.DeviceKeys {
				rows = append(rows, []string{
					escapeControl(dashIfEmpty(c.ID)),
					escapeControl(dashIfEmpty(c.Label)),
					escapeControl(dashIfEmpty(c.Alg)),
					escapeControl(dashIfEmpty(c.KeyID)),
					escapeControl(dashIfEmpty(c.JKT)),
					escapeControl(dashIfEmpty(c.Status)),
					formatUnixTime(c.CreatedAt),
					formatLastUsed(c.LastUsedAt),
				})
			}
			return rows
		}())
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func writeCredentialSection(b *strings.Builder, title string, n int, header []string, rows [][]string) {
	fmt.Fprintf(b, "%s (%d):\n", title, n)
	if n == 0 {
		b.WriteString("  (none)\n\n")
		return
	}
	var tb strings.Builder
	tw := tabwriter.NewWriter(&tb, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(header, "\t"))
	for _, row := range rows {
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	_ = tw.Flush()
	for _, line := range strings.Split(strings.TrimRight(tb.String(), "\n"), "\n") {
		b.WriteString("  ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
}

func formatLastUsed(v *int64) string {
	if v == nil {
		return "-"
	}
	return formatUnixTime(*v)
}

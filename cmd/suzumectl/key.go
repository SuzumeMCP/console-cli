package main

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"text/tabwriter"

	"github.com/SuzumeMCP/console-cli/internal/consoleclient"
	"github.com/SuzumeMCP/console-cli/internal/devicekey"
)

// runKey implements `suzumectl key ...`.
func (e *commandEnv) runKey(args []string) error {
	if len(args) == 0 {
		return usagef("key requires a subcommand: key generate|list|show|delete|register")
	}
	switch args[0] {
	case "generate":
		return e.keyGenerate(args[1:])
	case "list":
		return e.keyList(args[1:])
	case "show":
		return e.keyShow(args[1:])
	case "delete":
		return e.keyDelete(args[1:])
	case "register":
		return e.keyRegister(args[1:])
	default:
		return usagef("unknown key subcommand %q (available: generate, list, show, delete, register)", args[0])
	}
}

// deviceKeyDir resolves --key-dir or the default user configuration path.
func (e *commandEnv) deviceKeyDir() (string, error) {
	if strings.TrimSpace(e.opts.keyDir) != "" {
		return e.opts.keyDir, nil
	}
	dir, err := devicekey.DefaultDir()
	if err != nil {
		return "", fmt.Errorf("resolve default key directory: %w", err)
	}
	return dir, nil
}

// keyGenerate implements `suzumectl key generate [--alg rfc9421|dpop] [--label ...] [--key-dir ...]`.
func (e *commandEnv) keyGenerate(args []string) error {
	if len(args) > 0 {
		return usagef("key generate takes no arguments")
	}
	if err := e.checkFlags("'key generate'", allowedFlags{alg: true, label: true, keyDir: true}); err != nil {
		return err
	}
	alg, err := devicekey.ResolveAlg(e.opts.alg)
	if err != nil {
		return usagef("%s", err.Error())
	}
	if err := devicekey.ValidateLabel(e.opts.label); err != nil {
		return usagef("%s", err.Error())
	}
	dir, err := e.deviceKeyDir()
	if err != nil {
		return err
	}
	key, err := devicekey.Generate(dir, devicekey.GenerateOptions{Alg: alg, Label: e.opts.label})
	if err != nil {
		return err
	}
	if e.json {
		return writeJSONValue(e.stdout, key.Meta)
	}
	return writeDeviceKeyMeta(e.stdout, "Device key generated", key.Meta, true)
}

// keyList implements `suzumectl key list [--key-dir ...]`.
func (e *commandEnv) keyList(args []string) error {
	if len(args) > 0 {
		return usagef("key list takes no arguments")
	}
	if err := e.checkFlags("'key list'", allowedFlags{keyDir: true}); err != nil {
		return err
	}
	dir, err := e.deviceKeyDir()
	if err != nil {
		return err
	}
	keys, err := devicekey.List(dir)
	if err != nil {
		return err
	}
	if keys == nil {
		keys = []devicekey.Meta{}
	}
	if e.json {
		return writeJSONValue(e.stdout, keys)
	}
	if len(keys) == 0 {
		_, err := io.WriteString(e.stdout, "No device keys.\n")
		if err != nil {
			return fmt.Errorf("write output: %w", err)
		}
		return nil
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tALG\tKEY_ID\tLABEL\tID\tSERVER\tCREATED_AT")
	for _, k := range keys {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			escapeControl(k.Name),
			escapeControl(k.Alg),
			escapeControl(k.KeyID),
			dashIfEmpty(escapeControl(k.Label)),
			dashIfEmpty(escapeControl(k.ID)),
			dashIfEmpty(escapeControl(k.Server)),
			dashIfEmpty(escapeControl(k.CreatedAt)))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// keyShow implements `suzumectl key show <name-or-key-id> [--key-dir ...]`.
func (e *commandEnv) keyShow(args []string) error {
	if len(args) != 1 {
		return usagef("key show requires exactly one <name-or-key-id>")
	}
	if err := e.checkFlags("'key show'", allowedFlags{keyDir: true}); err != nil {
		return err
	}
	ref := args[0]
	dir, err := e.deviceKeyDir()
	if err != nil {
		return err
	}
	meta, err := devicekey.GetMeta(dir, ref)
	if err != nil {
		return keyRefError(err, ref)
	}
	if e.json {
		return writeJSONValue(e.stdout, meta)
	}
	return writeDeviceKeyMeta(e.stdout, "Device key", meta, true)
}

// keyDelete implements `suzumectl key delete <name-or-key-id> [--yes] [--key-dir ...]`.
func (e *commandEnv) keyDelete(args []string) error {
	if len(args) != 1 {
		return usagef("key delete requires exactly one <name-or-key-id>")
	}
	if err := e.checkFlags("'key delete'", allowedFlags{yes: true, keyDir: true}); err != nil {
		return err
	}
	ref := args[0]
	dir, err := e.deviceKeyDir()
	if err != nil {
		return err
	}
	meta, err := devicekey.GetMeta(dir, ref)
	if err != nil {
		return keyRefError(err, ref)
	}
	prompt := fmt.Sprintf("Delete device key '%s' (key_id %s)?\nThis removes the private key from local storage and cannot be undone.\nProceed?",
		escapeControl(meta.Name), escapeControl(meta.KeyID))
	if err := e.confirm(prompt); err != nil {
		return err
	}
	deleted, err := devicekey.Delete(dir, meta.Name)
	if err != nil {
		return keyRefError(err, ref)
	}
	if e.json {
		return writeJSONValue(e.stdout, struct {
			Deleted bool   `json:"deleted"`
			Name    string `json:"name"`
			KeyID   string `json:"key_id"`
		}{Deleted: true, Name: deleted.Name, KeyID: deleted.KeyID})
	}
	_, err = fmt.Fprintf(e.stdout, "Device key deleted\n  name: %s\n  key_id: %s\n",
		escapeControl(deleted.Name), escapeControl(deleted.KeyID))
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// registerGuidanceResult is the --json output of the first-registration
// guidance path of `key register` (public data only, never the private key).
type registerGuidanceResult struct {
	Registered        bool              `json:"registered"`
	BootstrapRequired bool              `json:"bootstrap_required"`
	Name              string            `json:"name"`
	Server            string            `json:"server"`
	Alg               string            `json:"alg"`
	KeyID             string            `json:"key_id"`
	JKT               string            `json:"jkt"`
	PublicKey         string            `json:"public_key"`
	Label             string            `json:"label,omitempty"`
	RequestBody       map[string]string `json:"request_body"`
	Instructions      []string          `json:"instructions"`
}

// registerResult is the --json output of a successful registration.
type registerResult struct {
	Registered bool   `json:"registered"`
	Name       string `json:"name"`
	Server     string `json:"server"`
	ID         string `json:"id"`
	Label      string `json:"label,omitempty"`
	Alg        string `json:"alg"`
	KeyID      string `json:"key_id"`
	JKT        string `json:"jkt"`
	Status     string `json:"status"`
	CreatedAt  int64  `json:"created_at"`
}

// keyRegister implements
// `suzumectl key register --server <url> --key <name-or-key-id> [--label <label>] [--auth-key <existing-key>]`.
func (e *commandEnv) keyRegister(args []string) error {
	if len(args) > 0 {
		return usagef("key register takes no positional arguments")
	}
	if err := e.checkFlags("'key register'", allowedFlags{label: true, keyDir: true, key: true, existingKey: true}); err != nil {
		return err
	}
	if strings.TrimSpace(e.opts.key) == "" {
		return usagef("--key <name-or-key-id> is required for 'key register'")
	}
	if strings.TrimSpace(e.opts.label) == "" {
		return usagef("--label <label> is required for 'key register'")
	}
	if err := devicekey.ValidateLabel(e.opts.label); err != nil {
		return usagef("%s", err.Error())
	}
	base, err := consoleclient.NormalizeServerBase(e.opts.server)
	if err != nil {
		return usagef("%s", err.Error())
	}
	server := canonicalServer(base)
	dir, err := e.deviceKeyDir()
	if err != nil {
		return err
	}
	target, err := devicekey.GetMeta(dir, e.opts.key)
	if err != nil {
		return keyRefError(err, e.opts.key)
	}
	if target.ID != "" && sameServer(target.Server, base) {
		return fmt.Errorf("device key %s is already registered on this server (id: %s)", escapeControl(target.Name), escapeControl(target.ID))
	}
	label := e.opts.label

	// Pick the authenticating key: explicit --auth-key, otherwise a single
	// locally recorded registered key for the same server.
	var authMeta devicekey.Meta
	if strings.TrimSpace(e.opts.existingKey) != "" {
		authMeta, err = devicekey.GetMeta(dir, e.opts.existingKey)
		if err != nil {
			return keyRefError(err, e.opts.existingKey)
		}
		if authMeta.Name == target.Name {
			return usagef("--auth-key must be a different, already registered device key")
		}
		if authMeta.Server != "" && !sameServer(authMeta.Server, base) {
			return usagef("--auth-key is registered to a different server")
		}
	} else {
		candidates, lerr := registeredKeysForServer(dir, base, target.Name)
		if lerr != nil {
			return lerr
		}
		switch len(candidates) {
		case 0:
			return e.writeRegisterGuidance(server, target, label)
		case 1:
			authMeta = candidates[0]
		default:
			return usagef("multiple registered device keys found for this server; pass --auth-key <name-or-key-id>")
		}
	}

	signingKey, err := devicekey.Load(dir, authMeta.Name)
	if err != nil {
		return noticeKeyLoadError(err, authMeta.Name)
	}
	client, err := consoleclient.New(base, signingKey, consoleclient.Options{})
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
	reauthToken, err := client.Reauth(ctx, consoleclient.ScopeKeysManage, consoleclient.ReauthTargetNew, code)
	if err != nil {
		return err
	}
	view, err := client.RegisterDeviceKey(ctx, label, target.Alg, target.PublicKey, reauthToken)
	if err != nil {
		return err
	}
	if view.KeyID != target.KeyID || view.JKT != target.JKT {
		return fmt.Errorf("server returned a different key_id/jkt for the registered key")
	}
	updated := target
	updated.ID = view.ID
	updated.Label = label
	updated.Server = server
	updated.JKT = view.JKT
	if err := devicekey.UpdateMeta(dir, updated); err != nil {
		return fmt.Errorf("device key was registered on the server (id: %s) but saving local metadata failed: %v",
			escapeControl(view.ID), err)
	}
	res := registerResult{
		Registered: true,
		Name:       updated.Name,
		Server:     server,
		ID:         view.ID,
		Label:      label,
		Alg:        updated.Alg,
		KeyID:      updated.KeyID,
		JKT:        updated.JKT,
		Status:     view.Status,
		CreatedAt:  view.CreatedAt,
	}
	if e.json {
		return writeJSONValue(e.stdout, res)
	}
	var b strings.Builder
	b.WriteString("Device key registered\n")
	fmt.Fprintf(&b, "  name: %s\n", escapeControl(res.Name))
	fmt.Fprintf(&b, "  id: %s\n", escapeControl(dashIfEmpty(res.ID)))
	fmt.Fprintf(&b, "  alg: %s\n", escapeControl(res.Alg))
	fmt.Fprintf(&b, "  key_id: %s\n", escapeControl(res.KeyID))
	fmt.Fprintf(&b, "  jkt: %s\n", escapeControl(res.JKT))
	fmt.Fprintf(&b, "  label: %s\n", escapeControl(dashIfEmpty(res.Label)))
	fmt.Fprintf(&b, "  server: %s\n", escapeControl(res.Server))
	fmt.Fprintf(&b, "  status: %s\n", escapeControl(dashIfEmpty(res.Status)))
	fmt.Fprintf(&b, "  created_at: %s\n", formatUnixTime(res.CreatedAt))
	if _, err := io.WriteString(e.stdout, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// writeRegisterGuidance explains how to perform the first device-key
// registration safely (no registered device key can authenticate it yet) and
// prints the public registration material, never the private key.
func (e *commandEnv) writeRegisterGuidance(server string, target devicekey.Meta, label string) error {
	instructions := []string{
		"Register this key once from an authenticated Web Console session (Settings > Credentials / device keys), or from an administrative path that can call POST /console/v0/auth/device-keys with a single-use reauth token (action_scope keys.manage, target_id \"new\").",
		"Send the JSON request body shown in request_body to POST <server>/console/v0/auth/device-keys.",
		"After the server answers 201 with the device key id (dk_...), use 'suzumectl auth status --server <url> --key " + target.Name + "' to confirm it works; once another registered device key exists, 'suzumectl key register' can register further keys with TOTP reauth.",
		"The private key stays in the local key directory and is never printed or uploaded.",
	}
	body := map[string]string{
		"label":      label,
		"alg":        target.Alg,
		"public_key": target.PublicKey,
	}
	if e.json {
		return writeJSONValue(e.stdout, registerGuidanceResult{
			Registered:        false,
			BootstrapRequired: true,
			Name:              target.Name,
			Server:            server,
			Alg:               target.Alg,
			KeyID:             target.KeyID,
			JKT:               target.JKT,
			PublicKey:         target.PublicKey,
			Label:             label,
			RequestBody:       body,
			Instructions:      instructions,
		})
	}
	var b strings.Builder
	b.WriteString("Device key is not registered yet (first device key)\n")
	fmt.Fprintf(&b, "  name: %s\n", escapeControl(target.Name))
	fmt.Fprintf(&b, "  server: %s\n", escapeControl(server))
	fmt.Fprintf(&b, "  alg: %s\n", escapeControl(target.Alg))
	fmt.Fprintf(&b, "  key_id: %s\n", escapeControl(target.KeyID))
	fmt.Fprintf(&b, "  jkt: %s\n", escapeControl(target.JKT))
	fmt.Fprintf(&b, "  label: %s\n", escapeControl(dashIfEmpty(label)))
	fmt.Fprintf(&b, "  public_key: %s\n", escapeControl(target.PublicKey))
	b.WriteString("\nHow to register the first device key:\n")
	for i, line := range instructions {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, line)
	}
	b.WriteString("\nRequest body for POST /console/v0/auth/device-keys:\n")
	fmt.Fprintf(&b, "  {\"label\":%q,\"alg\":%q,\"public_key\":%q}\n", label, target.Alg, target.PublicKey)
	if _, err := io.WriteString(e.stdout, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// registeredKeysForServer returns the locally recorded registered keys for
// the server, excluding excludeName.
func registeredKeysForServer(dir string, base *url.URL, excludeName string) ([]devicekey.Meta, error) {
	all, err := devicekey.List(dir)
	if err != nil {
		return nil, err
	}
	var out []devicekey.Meta
	for _, m := range all {
		if m.ID == "" || m.Name == excludeName || m.Server == "" {
			continue
		}
		if sameServer(m.Server, base) {
			out = append(out, m)
		}
	}
	return out, nil
}

// canonicalServer normalizes a validated base URL for local metadata
// comparison: lowercase scheme and host, no trailing slash on the path.
func canonicalServer(base *url.URL) string {
	if base == nil {
		return ""
	}
	u := *base
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}

func sameServer(stored string, base *url.URL) bool {
	if strings.TrimSpace(stored) == "" || base == nil {
		return false
	}
	u, err := consoleclient.NormalizeServerBase(stored)
	if err != nil {
		return false
	}
	return canonicalServer(u) == canonicalServer(base)
}

func keyRefError(err error, ref string) error {
	switch {
	case err == nil:
		return nil
	case stderrors.Is(err, devicekey.ErrNotFound):
		return usagef("device key not found: %s", escapeControl(ref))
	case stderrors.Is(err, devicekey.ErrAmbiguous):
		return usagef("device key reference is ambiguous: %s", escapeControl(ref))
	default:
		return err
	}
}

// noticeKeyLoadError keeps a not-found reference a usage error while
// surfacing store integrity/permission failures as general errors.
func noticeKeyLoadError(err error, ref string) error {
	return keyRefError(err, ref)
}

func writeDeviceKeyMeta(w io.Writer, heading string, m devicekey.Meta, withPublicKey bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", heading)
	fmt.Fprintf(&b, "  name: %s\n", escapeControl(m.Name))
	fmt.Fprintf(&b, "  alg: %s\n", escapeControl(m.Alg))
	fmt.Fprintf(&b, "  key_id: %s\n", escapeControl(m.KeyID))
	fmt.Fprintf(&b, "  jkt: %s\n", escapeControl(m.JKT))
	fmt.Fprintf(&b, "  label: %s\n", escapeControl(dashIfEmpty(m.Label)))
	fmt.Fprintf(&b, "  id: %s\n", escapeControl(dashIfEmpty(m.ID)))
	fmt.Fprintf(&b, "  server: %s\n", escapeControl(dashIfEmpty(m.Server)))
	fmt.Fprintf(&b, "  created_at: %s\n", escapeControl(dashIfEmpty(m.CreatedAt)))
	if withPublicKey {
		fmt.Fprintf(&b, "  public_key: %s\n", escapeControl(m.PublicKey))
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// writeJSONValue encodes v as one JSON value followed by a newline.
func writeJSONValue(w io.Writer, v any) error {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode JSON output: %w", err)
	}
	if _, err := io.WriteString(w, buf.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

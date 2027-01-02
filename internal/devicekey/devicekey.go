// Package devicekey manages suzumectl's local Console device keys.
//
// A device key is an ECDSA P-256 key used to authenticate Console HTTP
// requests without a browser session: alg "ecdsa-p256-sha256" signs requests
// with RFC 9421 HTTP Message Signatures (the default) and alg "ES256" signs
// DPoP proofs (RFC 9449). The two algorithms are exclusive, matching
// SuzumeMCP Server's device key contract.
//
// Keys are stored one directory per key under the key directory (default
// os.UserConfigDir()/suzumectl/keys):
//
//	<key-dir>/<name>/private_key.pem   PKCS#8 PEM, mode 0600
//	<key-dir>/<name>/meta.json         public metadata, mode 0600
//
// The key directory and every per-key directory must be mode 0700 (no group
// or other permissions). Symbolic links and existing loose permissions are
// refused (fail-closed). On Windows POSIX mode bits are not enforced by the
// filesystem; the private key still lives under the user's per-user profile
// directory whose default ACL grants access only to that user, symbolic links
// are still refused, and private key material is never written to stdout,
// stderr, errors or JSON output.
package devicekey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Device key signature algorithms (exclusive: one algorithm per key).
const (
	// AlgRFC9421 is the RFC 9421 HTTP Message Signature algorithm (default).
	AlgRFC9421 = "ecdsa-p256-sha256"
	// AlgDPoP is the DPoP proof JWT algorithm.
	AlgDPoP = "ES256"
)

const (
	keyIDPrefix     = "sha256:"
	metaFileName    = "meta.json"
	privateFileName = "private_key.pem"
	maxLabelRunes   = 128
	maxRefBytes     = 256
)

var (
	// ErrNotFound marks a key reference that matches no locally stored key.
	ErrNotFound = errors.New("device key not found")
	// ErrAmbiguous marks a key reference that matches more than one stored key.
	ErrAmbiguous = errors.New("device key reference is ambiguous")
	// ErrSymlink marks a key store path that is a symbolic link.
	ErrSymlink = errors.New("device key path is a symbolic link")
	// ErrBadPermissions marks a key store path whose permissions are too open.
	ErrBadPermissions = errors.New("device key permissions are too open")
	// ErrInconsistent marks a stored key whose metadata does not match its
	// public key or directory name.
	ErrInconsistent = errors.New("device key metadata is inconsistent")
)

// userConfigDir is a variable so tests can exercise the default location.
var userConfigDir = os.UserConfigDir

// DefaultDir returns the default device key directory:
// os.UserConfigDir()/suzumectl/keys.
func DefaultDir() (string, error) {
	base, err := userConfigDir()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(base) == "" {
		return "", errors.New("cannot resolve the user configuration directory")
	}
	return filepath.Join(base, "suzumectl", "keys"), nil
}

// Meta is the public metadata stored in meta.json (and printed by the CLI).
// It never contains private key material.
type Meta struct {
	Name      string `json:"name"`
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	JKT       string `json:"jkt"`
	PublicKey string `json:"public_key"`
	Label     string `json:"label,omitempty"`
	// ID is the server-assigned device key id (dk_...) once registered.
	ID     string `json:"id,omitempty"`
	Server string `json:"server,omitempty"`
	// CreatedAt is an RFC 3339 UTC timestamp.
	CreatedAt string `json:"created_at"`
}

// Key is a loaded device key: its public metadata and, when loaded with
// Load, its private key.
type Key struct {
	Meta Meta
	// Dir is the per-key directory holding private_key.pem and meta.json.
	Dir  string
	priv *ecdsa.PrivateKey
}

// ECDSAPrivateKey returns the loaded private key (nil when the key was loaded
// with GetMeta only).
func (k *Key) ECDSAPrivateKey() *ecdsa.PrivateKey {
	if k == nil {
		return nil
	}
	return k.priv
}

// String renders only the public identity of the key so formatting a Key with
// %v or %s can never expose private key material.
func (k *Key) String() string {
	if k == nil {
		return "<nil device key>"
	}
	return fmt.Sprintf("devicekey.Key{name=%s alg=%s key_id=%s}", k.Meta.Name, k.Meta.Alg, k.Meta.KeyID)
}

// GoString renders only the public identity of the key for %#v.
func (k *Key) GoString() string { return k.String() }

// GenerateOptions configures Generate.
type GenerateOptions struct {
	// Alg is AlgRFC9421 (default when empty) or AlgDPoP.
	Alg string
	// Label is an optional human-readable label.
	Label string
}

// ResolveAlg maps the CLI aliases (rfc9421 / dpop) and the canonical
// algorithm names to the canonical algorithm constant.
func ResolveAlg(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "rfc9421", AlgRFC9421:
		return AlgRFC9421, nil
	case "dpop", "es256":
		return AlgDPoP, nil
	default:
		return "", errors.New("invalid alg: must be rfc9421 (ecdsa-p256-sha256) or dpop (ES256)")
	}
}

// ValidateLabel checks an optional label: at most 128 runes and no control
// characters.
func ValidateLabel(label string) error {
	if label == "" {
		return nil
	}
	if !utf8.ValidString(label) {
		return errors.New("label is not valid UTF-8")
	}
	if utf8.RuneCountInString(label) > maxLabelRunes {
		return fmt.Errorf("label is too long (max %d characters)", maxLabelRunes)
	}
	for _, r := range label {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return errors.New("label contains a control character")
		}
	}
	return nil
}

// KeyIDFromSPKI derives key_id from an SPKI DER public key exactly as
// SuzumeMCP Server's crypto.KeyIDFromSPKI does:
// "sha256:" + lowercase hex(SHA-256(spkiDER)).
func KeyIDFromSPKI(spki []byte) string {
	sum := sha256.Sum256(spki)
	return keyIDPrefix + hex.EncodeToString(sum[:])
}

// PublicKeyFromSPKI parses an SPKI DER public key and accepts only ECDSA P-256.
func PublicKeyFromSPKI(spki []byte) (*ecdsa.PublicKey, error) {
	pubAny, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, errors.New("public_key is not a valid SPKI DER public key")
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
		return nil, errors.New("public_key must be an ECDSA P-256 key")
	}
	return pub, nil
}

// MarshalSPKI encodes pub as SPKI DER.
func MarshalSPKI(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, errors.New("public_key must be an ECDSA P-256 key")
	}
	return x509.MarshalPKIXPublicKey(pub)
}

// JWKThumbprint computes the RFC 7638 JWK thumbprint of a P-256 public key:
// base64url(sha256(`{"crv":"P-256","kty":"EC","x":"...","y":"..."}`))
// (unpadded), matching the server's jwkThumbprintP256.
func JWKThumbprint(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
		return "", errors.New("public_key must be an ECDSA P-256 key")
	}
	x := base64.RawURLEncoding.EncodeToString(pad32(pub.X))
	y := base64.RawURLEncoding.EncodeToString(pad32(pub.Y))
	canonical := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func pad32(v *big.Int) []byte {
	b := v.Bytes()
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// Generate creates a new ECDSA P-256 device key in dir and stores it with
// protected permissions (directory 0700, files 0600).
func Generate(dir string, opts GenerateOptions) (*Key, error) {
	alg := opts.Alg
	if alg == "" {
		alg = AlgRFC9421
	}
	if alg != AlgRFC9421 && alg != AlgDPoP {
		return nil, errors.New("alg must be ecdsa-p256-sha256 or ES256")
	}
	if err := ValidateLabel(opts.Label); err != nil {
		return nil, err
	}
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("key directory is empty")
	}
	if err := ensureKeyDir(dir, true); err != nil {
		return nil, err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-256 key: %w", err)
	}
	spki, err := MarshalSPKI(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	jkt, err := JWKThumbprint(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	keyID := KeyIDFromSPKI(spki)
	name := localName(alg, keyID)
	keyDirPath := filepath.Join(dir, name)
	if err := checkNoSymlink(keyDirPath); err == nil {
		return nil, fmt.Errorf("key directory for %s already exists", name)
	} else if !os.IsNotExist(err) && !errors.Is(err, ErrSymlink) {
		return nil, err
	}
	// Fail closed if an attacker planted a symlink at the new key directory.
	if fi, lerr := os.Lstat(keyDirPath); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: key directory", ErrSymlink)
		}
		return nil, fmt.Errorf("key directory for %s already exists", name)
	} else if !os.IsNotExist(lerr) {
		return nil, fmt.Errorf("inspect key directory: %w", lerr)
	}
	if err := os.Mkdir(keyDirPath, 0o700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}
	if err := os.Chmod(keyDirPath, 0o700); err != nil {
		_ = os.Remove(keyDirPath)
		return nil, fmt.Errorf("protect key directory: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(filepath.Join(keyDirPath, privateFileName))
			_ = os.Remove(filepath.Join(keyDirPath, metaFileName))
			_ = os.Remove(keyDirPath)
		}
	}()

	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	clear(der)
	if err := writeExclusiveFile(filepath.Join(keyDirPath, privateFileName), pemBytes); err != nil {
		return nil, fmt.Errorf("write private key: %w", err)
	}
	clear(pemBytes)

	meta := Meta{
		Name:      name,
		Alg:       alg,
		KeyID:     keyID,
		JKT:       jkt,
		PublicKey: base64.StdEncoding.EncodeToString(spki),
		Label:     opts.Label,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	k := &Key{Meta: meta, Dir: keyDirPath, priv: priv}
	if err := k.SaveMeta(); err != nil {
		return nil, err
	}
	cleanup = false
	return k, nil
}

func localName(alg, keyID string) string {
	prefix := "rfc9421"
	if alg == AlgDPoP {
		prefix = "dpop"
	}
	h := strings.TrimPrefix(keyID, keyIDPrefix)
	if len(h) > 12 {
		h = h[:12]
	}
	return prefix + "-" + h
}

// List returns the metadata of every stored key whose name has prefix (all
// keys when prefix is empty), sorted by name. A missing directory is an empty
// list.
func List(dir string) ([]Meta, error) {
	if err := ensureKeyDir(dir, false); err != nil {
		if os.IsNotExist(err) {
			return []Meta{}, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Meta{}, nil
		}
		return nil, fmt.Errorf("list key directory: %w", err)
	}
	out := make([]Meta, 0, len(entries))
	for _, ent := range entries {
		child := filepath.Join(dir, ent.Name())
		fi, err := os.Lstat(child)
		if err != nil {
			return nil, fmt.Errorf("inspect key entry: %w", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: key entry", ErrSymlink)
		}
		if !fi.IsDir() {
			continue
		}
		m, err := loadMetaFromDir(child)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// GetMeta resolves ref (local name, key_id, server id or jkt) and returns the
// key's public metadata without reading the private key.
func GetMeta(dir, ref string) (Meta, error) {
	ref = strings.TrimSpace(ref)
	if err := validateRef(ref); err != nil {
		return Meta{}, err
	}
	list, err := List(dir)
	if err != nil {
		return Meta{}, err
	}
	var matches []Meta
	for _, m := range list {
		if m.Name == ref || m.KeyID == ref || m.JKT == ref || (m.ID != "" && m.ID == ref) {
			matches = append(matches, m)
		}
	}
	switch len(matches) {
	case 0:
		return Meta{}, ErrNotFound
	case 1:
		return matches[0], nil
	default:
		return Meta{}, ErrAmbiguous
	}
}

// Load resolves ref and loads the key including its private key.
func Load(dir, ref string) (*Key, error) {
	m, err := GetMeta(dir, ref)
	if err != nil {
		return nil, err
	}
	return loadKeyFromDir(dir, m)
}

// UpdateMeta validates m and atomically rewrites meta.json for the stored key
// in dir without touching the private key.
func UpdateMeta(dir string, m Meta) error {
	if m.Name == "" {
		return fmt.Errorf("%w: missing key name", ErrInconsistent)
	}
	if err := validateMeta(m, m.Name); err != nil {
		return err
	}
	if err := ensureKeyDir(dir, false); err != nil {
		return err
	}
	keyDirPath, err := resolveKeyDir(dir, m.Name)
	if err != nil {
		return err
	}
	k := &Key{Meta: m, Dir: keyDirPath}
	return k.SaveMeta()
}

func loadKeyFromDir(dir string, m Meta) (*Key, error) {
	keyDirPath, err := resolveKeyDir(dir, m.Name)
	if err != nil {
		return nil, err
	}
	pemBytes, err := readProtectedFile(filepath.Join(keyDirPath, privateFileName))
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	block, rest := pem.Decode(pemBytes)
	clear(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("private key file is not a PKCS#8 PEM private key")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("private key file has trailing data")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	clear(block.Bytes)
	if err != nil {
		return nil, errors.New("private key file could not be parsed")
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || priv == nil || priv.Curve != elliptic.P256() {
		return nil, errors.New("private key is not an ECDSA P-256 key")
	}
	spki, err := MarshalSPKI(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	wantSPKI, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil || !bytes.Equal(spki, wantSPKI) {
		return nil, fmt.Errorf("%w: private key does not match public_key", ErrInconsistent)
	}
	if KeyIDFromSPKI(spki) != m.KeyID {
		return nil, fmt.Errorf("%w: key_id does not match public_key", ErrInconsistent)
	}
	return &Key{Meta: m, Dir: keyDirPath, priv: priv}, nil
}

// SaveMeta atomically rewrites meta.json for k (mode 0600). The private key is
// not touched.
func (k *Key) SaveMeta() error {
	if k == nil || k.Dir == "" {
		return errors.New("device key is not loaded from disk")
	}
	if err := ensureKeyDir(filepath.Dir(k.Dir), false); err != nil {
		return err
	}
	if fi, err := os.Lstat(k.Dir); err != nil {
		return fmt.Errorf("inspect key directory: %w", err)
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: key directory", ErrSymlink)
	} else if !fi.IsDir() {
		return errors.New("key path is not a directory")
	}
	if err := checkDirPerm(k.Dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(k.Meta, "", "  ")
	if err != nil {
		return fmt.Errorf("encode key metadata: %w", err)
	}
	data = append(data, '\n')
	target := filepath.Join(k.Dir, metaFileName)
	if fi, err := os.Lstat(target); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: metadata file", ErrSymlink)
		}
		if !fi.Mode().IsRegular() {
			return errors.New("metadata path is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect metadata file: %w", err)
	}
	tmp := filepath.Join(k.Dir, fmt.Sprintf(".meta-%d.tmp", time.Now().UnixNano()))
	if err := writeExclusiveFile(tmp, data); err != nil {
		return fmt.Errorf("write key metadata: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace key metadata: %w", err)
	}
	return nil
}

// Delete removes a stored key (private_key.pem, meta.json and the per-key
// directory). It refuses symbolic links and loose permissions.
func Delete(dir, ref string) (Meta, error) {
	m, err := GetMeta(dir, ref)
	if err != nil {
		return Meta{}, err
	}
	keyDirPath, err := resolveKeyDir(dir, m.Name)
	if err != nil {
		return Meta{}, err
	}
	for _, name := range []string{privateFileName, metaFileName} {
		p := filepath.Join(keyDirPath, name)
		fi, lerr := os.Lstat(p)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				continue
			}
			return Meta{}, fmt.Errorf("inspect key file: %w", lerr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return Meta{}, fmt.Errorf("%w: key file", ErrSymlink)
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return Meta{}, fmt.Errorf("remove key file: %w", err)
		}
	}
	if err := os.Remove(keyDirPath); err != nil && !os.IsNotExist(err) {
		return Meta{}, fmt.Errorf("remove key directory: %w", err)
	}
	return m, nil
}

// resolveKeyDir builds the path of the named per-key directory under dir and
// verifies it is a real 0700 directory, not a symbolic link.
func resolveKeyDir(dir, name string) (string, error) {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("%w: invalid key name", ErrInconsistent)
	}
	child := filepath.Join(dir, name)
	fi, err := os.Lstat(child)
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("inspect key directory: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: key directory", ErrSymlink)
	}
	if !fi.IsDir() {
		return "", errors.New("key path is not a directory")
	}
	if err := checkDirPerm(child); err != nil {
		return "", err
	}
	return child, nil
}

func loadMetaFromDir(keyDirPath string) (Meta, error) {
	if fi, err := os.Lstat(keyDirPath); err != nil {
		return Meta{}, fmt.Errorf("inspect key directory: %w", err)
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return Meta{}, fmt.Errorf("%w: key directory", ErrSymlink)
	} else if !fi.IsDir() {
		return Meta{}, errors.New("key path is not a directory")
	}
	if err := checkDirPerm(keyDirPath); err != nil {
		return Meta{}, err
	}
	data, err := readProtectedFile(filepath.Join(keyDirPath, metaFileName))
	if err != nil {
		return Meta{}, fmt.Errorf("read key metadata: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Meta
	if err := dec.Decode(&m); err != nil {
		return Meta{}, errors.New("key metadata is not valid JSON")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return Meta{}, errors.New("key metadata has trailing data")
	}
	if err := validateMeta(m, filepath.Base(keyDirPath)); err != nil {
		return Meta{}, err
	}
	return m, nil
}

func validateMeta(m Meta, dirName string) error {
	if m.Name == "" || m.Name != dirName {
		return fmt.Errorf("%w: key name does not match directory", ErrInconsistent)
	}
	if m.Alg != AlgRFC9421 && m.Alg != AlgDPoP {
		return fmt.Errorf("%w: unknown alg", ErrInconsistent)
	}
	if m.KeyID == "" || !strings.HasPrefix(m.KeyID, keyIDPrefix) {
		return fmt.Errorf("%w: invalid key_id", ErrInconsistent)
	}
	if m.JKT == "" {
		return fmt.Errorf("%w: missing jkt", ErrInconsistent)
	}
	spki, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: public_key is not base64", ErrInconsistent)
	}
	pub, err := PublicKeyFromSPKI(spki)
	if err != nil {
		return fmt.Errorf("%w: public_key is not a P-256 SPKI key", ErrInconsistent)
	}
	if KeyIDFromSPKI(spki) != m.KeyID {
		return fmt.Errorf("%w: key_id does not match public_key", ErrInconsistent)
	}
	jkt, err := JWKThumbprint(pub)
	if err != nil || jkt != m.JKT {
		return fmt.Errorf("%w: jkt does not match public_key", ErrInconsistent)
	}
	if m.CreatedAt == "" {
		return fmt.Errorf("%w: missing created_at", ErrInconsistent)
	}
	if err := ValidateLabel(m.Label); err != nil {
		return fmt.Errorf("%w: %v", ErrInconsistent, err)
	}
	return nil
}

func validateRef(ref string) error {
	if ref == "" {
		return errors.New("key reference is required")
	}
	if len(ref) > maxRefBytes {
		return errors.New("key reference is too long")
	}
	for i := 0; i < len(ref); i++ {
		if ref[i] < 0x20 || ref[i] == 0x7f {
			return errors.New("key reference contains a control character")
		}
	}
	return nil
}

// ensureKeyDir validates dir (and creates it with 0700 when create is true).
func ensureKeyDir(dir string, create bool) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("key directory is empty")
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("inspect key directory: %w", err)
		}
		if !create {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create key directory: %w", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("protect key directory: %w", err)
		}
		fi, err = os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("inspect key directory: %w", err)
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: key directory", ErrSymlink)
	}
	if !fi.IsDir() {
		return errors.New("key path is not a directory")
	}
	return checkDirPerm(dir)
}

func checkNoSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	return nil
}

// writeExclusiveFile creates a new file with mode 0600 (never following or
// replacing an existing path) and fsyncs it.
func writeExclusiveFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(path)
		return ErrSymlink
	}
	return checkFilePerm(fi, path)
}

// readProtectedFile opens path without following symbolic links, verifies it
// is a regular file with protected permissions and reads its contents.
func readProtectedFile(path string) ([]byte, error) {
	f, fi, err := openNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, err
		}
		return nil, fmt.Errorf("open protected file: %w", err)
	}
	defer f.Close()
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("protected path is not a regular file")
	}
	if err := checkFilePerm(fi, path); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, 64*1024))
}

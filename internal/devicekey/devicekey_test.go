package devicekey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "keys")
}

func mustGenerate(t *testing.T, dir, alg, label string) *Key {
	t.Helper()
	k, err := Generate(dir, GenerateOptions{Alg: alg, Label: label})
	if err != nil {
		t.Fatalf("Generate(%q): %v", alg, err)
	}
	return k
}

func TestGenerateRFC9421AndDPoP(t *testing.T) {
	dir := testDir(t)
	k := mustGenerate(t, dir, "", "laptop")
	if k.Meta.Alg != AlgRFC9421 {
		t.Fatalf("default alg = %q, want %q", k.Meta.Alg, AlgRFC9421)
	}
	if !strings.HasPrefix(k.Meta.Name, "rfc9421-") {
		t.Errorf("name = %q, want rfc9421- prefix", k.Meta.Name)
	}
	if k.Meta.Label != "laptop" {
		t.Errorf("label = %q", k.Meta.Label)
	}
	if k.ECDSAPrivateKey() == nil {
		t.Fatal("generated key has no private key")
	}
	if k.Meta.CreatedAt == "" {
		t.Error("created_at is empty")
	}

	spki, err := base64.StdEncoding.DecodeString(k.Meta.PublicKey)
	if err != nil {
		t.Fatalf("public_key is not base64: %v", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatalf("public_key is not SPKI DER: %v", err)
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("public_key is not ECDSA P-256: %T", pubAny)
	}

	// key_id = "sha256:" + hex(SHA-256(SPKI DER)) (server crypto.KeyIDFromSPKI).
	sum := sha256.Sum256(spki)
	wantKeyID := "sha256:" + hex.EncodeToString(sum[:])
	if k.Meta.KeyID != wantKeyID {
		t.Errorf("key_id = %q, want %q", k.Meta.KeyID, wantKeyID)
	}
	// jkt = RFC 7638 JWK thumbprint, base64url unpadded.
	x := base64.RawURLEncoding.EncodeToString(pad32Test(pub.X))
	y := base64.RawURLEncoding.EncodeToString(pad32Test(pub.Y))
	canonical := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	tsum := sha256.Sum256([]byte(canonical))
	wantJKT := base64.RawURLEncoding.EncodeToString(tsum[:])
	if k.Meta.JKT != wantJKT {
		t.Errorf("jkt = %q, want %q", k.Meta.JKT, wantJKT)
	}
	if strings.Contains(wantJKT, "=") {
		t.Errorf("jkt must be unpadded: %q", wantJKT)
	}

	// Formatting the Key never exposes private key material.
	for _, rendered := range []string{fmt.Sprintf("%v", k), fmt.Sprintf("%+v", k), fmt.Sprintf("%#v", k), k.String()} {
		if strings.Contains(rendered, "PRIVATE") || strings.Contains(rendered, "D=") {
			t.Errorf("Key formatting leaked private material: %q", rendered)
		}
	}

	// Private key file is PKCS#8 PEM with 0600; meta.json is 0600; dirs 0700.
	privPath := filepath.Join(dir, k.Meta.Name, "private_key.pem")
	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	block, _ := pem.Decode(privBytes)
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("private key is not a PKCS#8 PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || priv.PublicKey.X.Cmp(pub.X) != 0 || priv.PublicKey.Y.Cmp(pub.Y) != 0 {
		t.Fatal("private key does not match public_key")
	}

	if runtime.GOOS != "windows" {
		for _, tc := range []struct {
			path string
			want os.FileMode
		}{
			{dir, 0o700},
			{filepath.Join(dir, k.Meta.Name), 0o700},
			{privPath, 0o600},
			{filepath.Join(dir, k.Meta.Name, "meta.json"), 0o600},
		} {
			fi, err := os.Lstat(tc.path)
			if err != nil {
				t.Fatalf("stat %s: %v", tc.path, err)
			}
			if fi.Mode().Perm() != tc.want {
				t.Errorf("%s mode = %04o, want %04o", tc.path, fi.Mode().Perm(), tc.want)
			}
		}
	}

	// Public metadata JSON never contains private key material.
	metaJSON, err := json.Marshal(k.Meta)
	if err != nil {
		t.Fatalf("marshal meta: %v", err)
	}
	for _, forbidden := range []string{"PRIVATE KEY", "private_key", string(privBytes[len(privBytes)/2 : len(privBytes)/2+16])} {
		if strings.Contains(string(metaJSON), forbidden) {
			t.Errorf("meta JSON leaked private material %q", forbidden)
		}
	}
	if strings.Contains(strings.ToLower(string(metaJSON)), `"d"`) {
		t.Errorf("meta JSON has unexpected private fields: %s", metaJSON)
	}

	// DPoP key.
	dk := mustGenerate(t, dir, AlgDPoP, "phone")
	if dk.Meta.Alg != AlgDPoP {
		t.Errorf("dpop alg = %q", dk.Meta.Alg)
	}
	if !strings.HasPrefix(dk.Meta.Name, "dpop-") {
		t.Errorf("dpop name = %q", dk.Meta.Name)
	}
	if dk.Meta.Name == k.Meta.Name || dk.Meta.KeyID == k.Meta.KeyID {
		t.Error("second key collided with the first")
	}
}

func TestGenerateRejectsInvalidInput(t *testing.T) {
	dir := testDir(t)
	if _, err := Generate(dir, GenerateOptions{Alg: "Ed25519"}); err == nil {
		t.Error("Generate accepted an unsupported alg")
	}
	if _, err := Generate(dir, GenerateOptions{Label: "bad\nlabel"}); err == nil {
		t.Error("Generate accepted a control character in the label")
	}
	if _, err := Generate(dir, GenerateOptions{Label: strings.Repeat("a", 129)}); err == nil {
		t.Error("Generate accepted an over-long label")
	}
	if _, err := Generate("", GenerateOptions{}); err == nil {
		t.Error("Generate accepted an empty key directory")
	}
}

func TestResolveAlg(t *testing.T) {
	cases := map[string]string{
		"":                  AlgRFC9421,
		"rfc9421":           AlgRFC9421,
		"ecdsa-p256-sha256": AlgRFC9421,
		"dpop":              AlgDPoP,
		"ES256":             AlgDPoP,
		"es256":             AlgDPoP,
	}
	for in, want := range cases {
		got, err := ResolveAlg(in)
		if err != nil || got != want {
			t.Errorf("ResolveAlg(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ResolveAlg("RS256"); err == nil {
		t.Error("ResolveAlg accepted RS256")
	}
}

func TestValidateLabel(t *testing.T) {
	for _, ok := range []string{"", "laptop", "開発用 PC", strings.Repeat("あ", 128)} {
		if err := ValidateLabel(ok); err != nil {
			t.Errorf("ValidateLabel(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"a\x00b", "a\nb", "a\x1bb", strings.Repeat("あ", 129), string([]byte{0xff})} {
		if err := ValidateLabel(bad); err == nil {
			t.Errorf("ValidateLabel(%q) = nil, want error", bad)
		}
	}
}

func TestListShowLoadDelete(t *testing.T) {
	dir := testDir(t)
	k1 := mustGenerate(t, dir, AlgRFC9421, "one")
	k2 := mustGenerate(t, dir, AlgDPoP, "two")

	list, err := List(dir)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("List len = %d, want 2", len(list))
	}
	if list[0].Name > list[1].Name {
		t.Errorf("List is not sorted by name: %q > %q", list[0].Name, list[1].Name)
	}

	for _, ref := range []string{k1.Meta.Name, k1.Meta.KeyID, k1.Meta.JKT} {
		m, err := GetMeta(dir, ref)
		if err != nil {
			t.Errorf("GetMeta(%q): %v", ref, err)
			continue
		}
		if m.Name != k1.Meta.Name {
			t.Errorf("GetMeta(%q) = %q, want %q", ref, m.Name, k1.Meta.Name)
		}
	}
	if _, err := GetMeta(dir, "sha256:"+strings.Repeat("0", 64)); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetMeta(unknown) err = %v, want ErrNotFound", err)
	}
	if _, err := GetMeta(dir, "../escape"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetMeta(traversal) err = %v, want ErrNotFound", err)
	}
	if _, err := GetMeta(dir, "bad\x01ref"); err == nil {
		t.Error("GetMeta accepted a control character in the ref")
	}
	if _, err := GetMeta(dir, ""); err == nil {
		t.Error("GetMeta accepted an empty ref")
	}

	loaded, err := Load(dir, k1.Meta.KeyID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.ECDSAPrivateKey() == nil {
		t.Fatal("Load did not load the private key")
	}
	if loaded.Meta.Name != k1.Meta.Name {
		t.Errorf("Load name = %q", loaded.Meta.Name)
	}

	// Deleting by key_id removes the key directory.
	m, err := Delete(dir, k1.Meta.KeyID)
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if m.Name != k1.Meta.Name {
		t.Errorf("Delete returned %q", m.Name)
	}
	if _, err := os.Stat(filepath.Join(dir, k1.Meta.Name)); !os.IsNotExist(err) {
		t.Errorf("key directory still present after Delete: %v", err)
	}
	if _, err := Load(dir, k1.Meta.Name); !errors.Is(err, ErrNotFound) {
		t.Errorf("Load after Delete err = %v, want ErrNotFound", err)
	}
	list, err = List(dir)
	if err != nil || len(list) != 1 || list[0].Name != k2.Meta.Name {
		t.Errorf("List after Delete = %+v, %v", list, err)
	}
	if _, err := Delete(dir, k1.Meta.Name); !errors.Is(err, ErrNotFound) {
		t.Errorf("Delete already deleted err = %v, want ErrNotFound", err)
	}
}

func TestListMissingDirIsEmpty(t *testing.T) {
	list, err := List(filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatalf("List missing: %v", err)
	}
	if list == nil || len(list) != 0 {
		t.Errorf("List missing = %#v, want non-nil empty slice", list)
	}
}

func TestPermissionsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits are not enforced on Windows")
	}
	dir := testDir(t)
	k := mustGenerate(t, dir, AlgRFC9421, "")
	keyDirPath := filepath.Join(dir, k.Meta.Name)

	// Loose file permission on the private key.
	privPath := filepath.Join(keyDirPath, "private_key.pem")
	if err := os.Chmod(privPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, k.Meta.Name); !errors.Is(err, ErrBadPermissions) {
		t.Errorf("Load loose private key err = %v, want ErrBadPermissions", err)
	}
	if err := os.Chmod(privPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Loose permission on meta.json.
	metaPath := filepath.Join(keyDirPath, "meta.json")
	if err := os.Chmod(metaPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := GetMeta(dir, k.Meta.Name); !errors.Is(err, ErrBadPermissions) {
		t.Errorf("GetMeta loose meta err = %v, want ErrBadPermissions", err)
	}
	if err := os.Chmod(metaPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Loose permission on the per-key directory.
	if err := os.Chmod(keyDirPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := List(dir); !errors.Is(err, ErrBadPermissions) {
		t.Errorf("List loose key dir err = %v, want ErrBadPermissions", err)
	}
	if err := os.Chmod(keyDirPath, 0o700); err != nil {
		t.Fatal(err)
	}

	// Loose permission on the key directory itself.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := List(dir); !errors.Is(err, ErrBadPermissions) {
		t.Errorf("List loose key root err = %v, want ErrBadPermissions", err)
	}
	if _, err := Generate(dir, GenerateOptions{}); !errors.Is(err, ErrBadPermissions) {
		t.Errorf("Generate into loose key root err = %v, want ErrBadPermissions", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestSymlinksRefused(t *testing.T) {
	dir := testDir(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(t.TempDir(), "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := Generate(linkDir, GenerateOptions{}); !errors.Is(err, ErrSymlink) {
		t.Errorf("Generate with symlink key dir err = %v, want ErrSymlink", err)
	}
	if _, err := List(linkDir); !errors.Is(err, ErrSymlink) {
		t.Errorf("List with symlink key dir err = %v, want ErrSymlink", err)
	}

	k := mustGenerate(t, dir, AlgRFC9421, "")
	keyDirPath := filepath.Join(dir, k.Meta.Name)

	// Symlink replacing private_key.pem.
	privPath := filepath.Join(keyDirPath, "private_key.pem")
	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other.pem")
	if err := os.WriteFile(other, privBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(privPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, privPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, k.Meta.Name); !errors.Is(err, ErrSymlink) {
		t.Errorf("Load with symlink private key err = %v, want ErrSymlink", err)
	}
	if err := os.Remove(privPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privPath, privBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink replacing meta.json.
	metaPath := filepath.Join(keyDirPath, "meta.json")
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	otherMeta := filepath.Join(t.TempDir(), "meta.json")
	if err := os.WriteFile(otherMeta, metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(metaPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(otherMeta, metaPath); err != nil {
		t.Fatal(err)
	}
	if _, err := GetMeta(dir, k.Meta.Name); !errors.Is(err, ErrSymlink) {
		t.Errorf("GetMeta with symlink meta err = %v, want ErrSymlink", err)
	}
	if err := os.Remove(metaPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink substituting a per-key directory in the key root.
	dir2 := testDir(t)
	if err := os.MkdirAll(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyDirPath, filepath.Join(dir2, k.Meta.Name)); err != nil {
		t.Fatal(err)
	}
	if _, err := List(dir2); !errors.Is(err, ErrSymlink) {
		t.Errorf("List with symlink key entry err = %v, want ErrSymlink", err)
	}
}

func TestUpdateMeta(t *testing.T) {
	dir := testDir(t)
	k := mustGenerate(t, dir, AlgRFC9421, "old")
	updated := k.Meta
	updated.ID = "dk_test123"
	updated.Server = "https://example.test"
	updated.Label = "new"
	if err := UpdateMeta(dir, updated); err != nil {
		t.Fatalf("UpdateMeta: %v", err)
	}
	got, err := GetMeta(dir, "dk_test123")
	if err != nil {
		t.Fatalf("GetMeta after UpdateMeta: %v", err)
	}
	if got.ID != "dk_test123" || got.Server != "https://example.test" || got.Label != "new" {
		t.Errorf("updated meta = %+v", got)
	}
	// The private key is still intact and loads.
	loaded, err := Load(dir, k.Meta.Name)
	if err != nil {
		t.Fatalf("Load after UpdateMeta: %v", err)
	}
	if loaded.Meta.ID != "dk_test123" {
		t.Errorf("loaded ID = %q", loaded.Meta.ID)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(filepath.Join(dir, k.Meta.Name, "meta.json"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("meta.json mode = %04o after UpdateMeta, want 0600", fi.Mode().Perm())
		}
	}
	// Invalid metadata is refused.
	bad := updated
	bad.Label = "bad\nlabel"
	if err := UpdateMeta(dir, bad); !errors.Is(err, ErrInconsistent) {
		t.Errorf("UpdateMeta bad label err = %v, want ErrInconsistent", err)
	}
	bad = updated
	bad.KeyID = "sha256:" + strings.Repeat("0", 64)
	if err := UpdateMeta(dir, bad); !errors.Is(err, ErrInconsistent) {
		t.Errorf("UpdateMeta mismatched key_id err = %v, want ErrInconsistent", err)
	}
	if err := UpdateMeta(dir, Meta{}); err == nil {
		t.Error("UpdateMeta accepted an empty name")
	}
}

func TestInconsistentMetaRejected(t *testing.T) {
	dir := testDir(t)
	k := mustGenerate(t, dir, AlgDPoP, "")
	metaPath := filepath.Join(dir, k.Meta.Name, "meta.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m.JKT = "wrong-jkt"
	bad, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(metaPath, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := GetMeta(dir, k.Meta.Name); !errors.Is(err, ErrInconsistent) {
		t.Errorf("GetMeta with wrong jkt err = %v, want ErrInconsistent", err)
	}
	// Malformed JSON.
	if err := os.WriteFile(metaPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := GetMeta(dir, k.Meta.Name); err == nil {
		t.Error("GetMeta accepted malformed meta JSON")
	}
}

func TestDefaultDir(t *testing.T) {
	old := userConfigDir
	t.Cleanup(func() { userConfigDir = old })
	userConfigDir = func() (string, error) { return "/home/tester/.config", nil }
	got, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	want := filepath.Join("/home/tester/.config", "suzumectl", "keys")
	if got != want {
		t.Errorf("DefaultDir = %q, want %q", got, want)
	}
	userConfigDir = func() (string, error) { return "", errors.New("no home") }
	if _, err := DefaultDir(); err == nil {
		t.Error("DefaultDir ignored UserConfigDir error")
	}
	userConfigDir = func() (string, error) { return "  ", nil }
	if _, err := DefaultDir(); err == nil {
		t.Error("DefaultDir accepted an empty config dir")
	}
}

func pad32Test(v *big.Int) []byte {
	b := v.Bytes()
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

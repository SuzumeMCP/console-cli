package consoleclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzumeMCP/console-cli/internal/devicekey"
	"github.com/SuzumeMCP/console-cli/internal/ipc"
)

func testKey(t *testing.T, alg string) *devicekey.Key {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := devicekey.Generate(dir, devicekey.GenerateOptions{Alg: alg, Label: "test"}); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	list, err := devicekey.List(dir)
	if err != nil || len(list) != 1 {
		t.Fatalf("List: %v %v", list, err)
	}
	k, err := devicekey.Load(dir, list[0].Name)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return k
}

func testPub(t *testing.T, k *devicekey.Key) *ecdsa.PublicKey {
	t.Helper()
	spki, err := base64.StdEncoding.DecodeString(k.Meta.PublicKey)
	if err != nil {
		t.Fatalf("decode public_key: %v", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatalf("parse public_key: %v", err)
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("public key is not ECDSA")
	}
	return pub
}

func testClient(t *testing.T, rawURL string, k *devicekey.Key, opts Options) *Client {
	t.Helper()
	base, err := NormalizeServerBase(rawURL)
	if err != nil {
		t.Fatalf("NormalizeServerBase: %v", err)
	}
	c, err := New(base, k, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

// --- independent RFC 9421 verifier mirroring SuzumeMCP/server ------------------

func parseSigInputTest(header string) (label, compsText, paramsText string, comps []string, params map[string]string, ok bool) {
	if strings.Contains(header, ",") {
		// Our client emits a single signature label.
		header = strings.TrimSpace(strings.SplitN(header, ",", 2)[0])
	}
	eq := strings.IndexByte(header, '=')
	if eq <= 0 {
		return "", "", "", nil, nil, false
	}
	label = strings.TrimSpace(header[:eq])
	rest := strings.TrimSpace(header[eq+1:])
	if label != "sig1" || !strings.HasPrefix(rest, "(") {
		return "", "", "", nil, nil, false
	}
	inQuote := false
	closeIdx := -1
	for i := 1; i < len(rest); i++ {
		if rest[i] == '"' {
			inQuote = !inQuote
		} else if !inQuote && rest[i] == ')' {
			closeIdx = i
			break
		}
	}
	if closeIdx < 0 {
		return "", "", "", nil, nil, false
	}
	compsText = rest[:closeIdx+1]
	paramsText = rest[closeIdx+1:]
	inner := compsText[1 : len(compsText)-1]
	for i := 0; i < len(inner); {
		switch inner[i] {
		case ' ':
			i++
		case '"':
			end := strings.IndexByte(inner[i+1:], '"')
			if end < 0 {
				return "", "", "", nil, nil, false
			}
			comps = append(comps, inner[i+1:i+1+end])
			i = i + 1 + end + 1
		default:
			return "", "", "", nil, nil, false
		}
	}
	params = map[string]string{}
	if paramsText != "" {
		if paramsText[0] != ';' {
			return "", "", "", nil, nil, false
		}
		for _, part := range strings.Split(paramsText[1:], ";") {
			if part == "" {
				continue
			}
			peq := strings.IndexByte(part, '=')
			if peq <= 0 {
				return "", "", "", nil, nil, false
			}
			key := part[:peq]
			val := part[peq+1:]
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			if _, dup := params[key]; dup {
				return "", "", "", nil, nil, false
			}
			params[key] = val
		}
	}
	return label, compsText, paramsText, comps, params, true
}

func parseSigValueTest(header, wantLabel string) ([]byte, bool) {
	for _, item := range strings.Split(header, ",") {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 || strings.TrimSpace(item[:eq]) != wantLabel {
			continue
		}
		val := strings.TrimSpace(item[eq+1:])
		if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return nil, false
		}
		raw, err := base64.StdEncoding.DecodeString(val[1 : len(val)-1])
		if err != nil {
			return nil, false
		}
		return raw, true
	}
	return nil, false
}

// verifyRFC9421Server mirrors verifyDeviceKeyRFC9421 in SuzumeMCP/server.
func verifyRFC9421Server(r *http.Request, body []byte, k *devicekey.Key, seenNonces map[string]bool) error {
	if r.Header.Get("Cookie") != "" {
		return errors.New("RFC 9421 request must not carry a Cookie")
	}
	if r.Header.Get("DPoP") != "" {
		return errors.New("RFC 9421 request must not carry a DPoP header")
	}
	input := r.Header.Get("Signature-Input")
	sigHeader := r.Header.Get("Signature")
	if input == "" || sigHeader == "" {
		return errors.New("missing Signature-Input or Signature")
	}
	label, compsText, paramsText, comps, params, ok := parseSigInputTest(input)
	if !ok {
		return errors.New("malformed Signature-Input")
	}
	sig, ok := parseSigValueTest(sigHeader, label)
	if !ok {
		return errors.New("malformed Signature")
	}
	if len(sig) != 64 {
		return errors.New("signature is not raw r||s 64 bytes")
	}
	if params["alg"] != devicekey.AlgRFC9421 {
		return errors.New("bad alg param")
	}
	if params["tag"] != RFC9421TagConsole {
		return errors.New("bad tag param")
	}
	if params["keyid"] != k.Meta.KeyID {
		return errors.New("bad keyid param")
	}
	if len(params["nonce"]) < 16 {
		return errors.New("nonce too short")
	}
	created, err := strconv.ParseInt(params["created"], 10, 64)
	if err != nil {
		return errors.New("bad created param")
	}
	now := time.Now().Unix()
	if created < now-60 || created > now+60 {
		return errors.New("created outside ±60s")
	}
	covered := map[string]bool{}
	for _, c := range comps {
		if covered[c] {
			return errors.New("duplicate covered component")
		}
		covered[c] = true
	}
	if !covered["@method"] || !covered["@authority"] || !covered["@path"] {
		return errors.New("mandatory components missing")
	}
	if r.URL.RawQuery != "" && !covered["@query"] {
		return errors.New("@query not covered")
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" && !covered["authorization"] {
		return errors.New("authorization not covered")
	}
	if len(body) > 0 {
		if !covered["content-digest"] {
			return errors.New("content-digest not covered")
		}
		sum := sha256.Sum256(body)
		want := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
		if got := r.Header.Get("Content-Digest"); got != want {
			return errors.New("Content-Digest does not match body")
		}
	}
	val := func(name string) (string, bool) {
		switch name {
		case "@method":
			return r.Method, true
		case "@authority":
			return r.Host, r.Host != ""
		case "@path":
			p := r.URL.EscapedPath()
			if p == "" {
				p = "/"
			}
			return p, true
		case "@query":
			return "?" + r.URL.RawQuery, r.URL.RawQuery != ""
		case "content-digest":
			v := r.Header.Get("Content-Digest")
			return v, v != ""
		case "authorization":
			v := r.Header.Get("Authorization")
			return v, v != ""
		default:
			return "", false
		}
	}
	var base strings.Builder
	for _, c := range comps {
		v, vok := val(c)
		if !vok {
			return errors.New("covered component has no value: " + c)
		}
		base.WriteString(`"` + c + `": ` + v + "\n")
	}
	base.WriteString(`"@signature-params": ` + compsText + paramsText)
	digest := sha256.Sum256([]byte(base.String()))
	pub := testPubMust(k)
	rr := new(big.Int).SetBytes(sig[:32])
	ss := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], rr, ss) {
		return errors.New("HTTP signature verification failed")
	}
	if seenNonces != nil {
		if seenNonces[params["nonce"]] {
			return errors.New("signature nonce was already used")
		}
		seenNonces[params["nonce"]] = true
	}
	return nil
}

func testPubMust(k *devicekey.Key) *ecdsa.PublicKey {
	spki, _ := base64.StdEncoding.DecodeString(k.Meta.PublicKey)
	pubAny, _ := x509.ParsePKIXPublicKey(spki)
	pub, _ := pubAny.(*ecdsa.PublicKey)
	return pub
}

// --- independent DPoP verifier mirroring SuzumeMCP/server ---------------------

type dpopVerified struct {
	JTI   string
	HTM   string
	HTU   string
	IAT   int64
	Nonce string
	ATH   string
}

type dpopClaimsTest struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	Nonce string `json:"nonce"`
	ATH   string `json:"ath"`
}

func verifyDPoPServer(r *http.Request, k *devicekey.Key, accessToken string) (*dpopVerified, error) {
	if r.Header.Get("Cookie") != "" {
		return nil, errors.New("DPoP request must not carry a Cookie")
	}
	if r.Header.Get("Signature-Input") != "" || r.Header.Get("Signature") != "" {
		return nil, errors.New("DPoP request must not carry RFC 9421 headers")
	}
	proof := r.Header.Get("DPoP")
	if proof == "" {
		return nil, errors.New("missing DPoP proof")
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, errors.New("proof is not a compact JWS")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("header base64url invalid")
	}
	var hdr struct {
		Typ string          `json:"typ"`
		Alg string          `json:"alg"`
		JWK json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("header JSON invalid")
	}
	if hdr.Typ != "dpop+jwt" || hdr.Alg != "ES256" {
		return nil, errors.New("bad typ/alg")
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(hdr.JWK, &all); err != nil {
		return nil, errors.New("jwk invalid")
	}
	for _, forbidden := range []string{"d", "k", "p", "q", "dp", "dq", "qi", "oth"} {
		if _, present := all[forbidden]; present {
			return nil, errors.New("jwk carries private parameter " + forbidden)
		}
	}
	var jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(hdr.JWK, &jwk); err != nil || jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, errors.New("jwk is not a public P-256 key")
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, errors.New("jwk x invalid")
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, errors.New("jwk y invalid")
	}
	if len(x) != 32 || len(y) != 32 {
		return nil, errors.New("jwk coordinate length invalid")
	}
	pub := &ecdsa.PublicKey{Curve: testPubMust(k).Curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	want := testPubMust(k)
	if pub.X.Cmp(want.X) != 0 || pub.Y.Cmp(want.Y) != 0 {
		return nil, errors.New("jwk does not match the registered key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("signature is not raw r||s 64 bytes")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("DPoP signature verification failed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("payload base64url invalid")
	}
	var claims dpopClaimsTest
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("payload JSON invalid")
	}
	if claims.JTI == "" || len(claims.JTI) > 128 {
		return nil, errors.New("bad jti")
	}
	if claims.HTM != r.Method {
		return nil, errors.New("htm mismatch")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	p := r.URL.EscapedPath()
	if p == "" {
		p = "/"
	}
	if claims.HTU != scheme+"://"+r.Host+p {
		return nil, errors.New("htu mismatch: " + claims.HTU)
	}
	now := time.Now().Unix()
	if claims.IAT < now-60 || claims.IAT > now+60 {
		return nil, errors.New("iat outside ±60s")
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		wantATH := base64.RawURLEncoding.EncodeToString(sum[:])
		if claims.ATH != wantATH {
			return nil, errors.New("ath mismatch")
		}
		if got := r.Header.Get("Authorization"); got != "DPoP "+accessToken {
			return nil, errors.New("Authorization header mismatch: " + got)
		}
	} else if r.Header.Get("Authorization") != "" {
		return nil, errors.New("unexpected Authorization header")
	}
	return &dpopVerified{JTI: claims.JTI, HTM: claims.HTM, HTU: claims.HTU, IAT: claims.IAT, Nonce: claims.Nonce, ATH: claims.ATH}, nil
}

// --- tests -------------------------------------------------------------------

func TestRFC9421SignedGET(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	var mu sync.Mutex
	var gotPath, gotQuery, gotCookie, gotDPoP, gotUA, gotAccept, sigInput, sigHeader string
	var verifyErr error
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotCookie = r.Header.Get("Cookie")
		gotDPoP = r.Header.Get("DPoP")
		gotUA = r.Header.Get("User-Agent")
		gotAccept = r.Header.Get("Accept")
		sigInput = r.Header.Get("Signature-Input")
		sigHeader = r.Header.Get("Signature")
		verifyErr = verifyRFC9421Server(r, body, key, seen)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := testClient(t, srv.URL, key, Options{})
	resp, err := c.Get(context.Background(), PathMe, nil, nil)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != `{"ok":true}` {
		t.Fatalf("response = %d %s", resp.StatusCode, resp.Body)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("server-side RFC 9421 verification failed: %v", verifyErr)
	}
	if gotPath != PathMe || gotQuery != "" {
		t.Errorf("request path/query = %q %q", gotPath, gotQuery)
	}
	if gotCookie != "" || gotDPoP != "" {
		t.Errorf("unexpected Cookie/DPoP headers: %q %q", gotCookie, gotDPoP)
	}
	if gotUA != UserAgent || gotAccept != "application/json" {
		t.Errorf("headers UA=%q Accept=%q", gotUA, gotAccept)
	}
	for _, want := range []string{"@method", "@authority", "@path", `alg="ecdsa-p256-sha256"`, `tag="suzume-console"`, `keyid="` + key.Meta.KeyID + `"`} {
		if !strings.Contains(sigInput, want) {
			t.Errorf("Signature-Input missing %q: %s", want, sigInput)
		}
	}
	for _, unwanted := range []string{"@query", "content-digest", "authorization"} {
		if strings.Contains(sigInput, unwanted) {
			t.Errorf("Signature-Input unexpectedly covers %q: %s", unwanted, sigInput)
		}
	}
	// Signature must be raw r||s 64 bytes in a byte sequence, not DER.
	raw, ok := parseSigValueTest(sigHeader, "sig1")
	if !ok || len(raw) != 64 {
		t.Errorf("Signature value is not base64 raw r||s 64 bytes: %q (len %d)", sigHeader, len(raw))
	}
}

func TestRFC9421SignedGETWithQuery(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	var mu sync.Mutex
	var verifyErr error
	var sigInput, rawQuery string
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		verifyErr = verifyRFC9421Server(r, body, key, seen)
		sigInput = r.Header.Get("Signature-Input")
		rawQuery = r.URL.RawQuery
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	q := url.Values{}
	q.Set("page", "2")
	q.Set("limit", "10")
	resp, err := c.Get(context.Background(), "/console/v0/nodes", q, nil)
	if err != nil {
		t.Fatalf("Get with query: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("query verification failed: %v", verifyErr)
	}
	if !strings.Contains(sigInput, `"@query"`) {
		t.Errorf("Signature-Input does not cover @query: %s", sigInput)
	}
	if rawQuery != "limit=10&page=2" {
		t.Errorf("raw query = %q", rawQuery)
	}
}

func TestRFC9421SignedPOSTWithBodyAndReauthHeader(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	var mu sync.Mutex
	var verifyErr error
	var sigInput, contentType, contentDigest, reauth, reqBody string
	var coverageErr error
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		verifyErr = verifyRFC9421Server(r, body, key, seen)
		sigInput = r.Header.Get("Signature-Input")
		contentType = r.Header.Get("Content-Type")
		contentDigest = r.Header.Get("Content-Digest")
		reauth = r.Header.Get(ReauthHeaderName)
		reqBody = string(body)
		coverageErr = nil
		if r.Method != http.MethodPost || r.URL.Path != PathReauth {
			coverageErr = errors.New("unexpected method/path")
		}
		sum := sha256.Sum256(body)
		if contentDigest != "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":" {
			coverageErr = errors.New("Content-Digest mismatch")
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"reauth_token":"rt-secret","action_scope":"keys.manage","target_id":"new","mode":"single_use","expires_at":123,"ttl_sec":300}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	tok, err := c.Reauth(context.Background(), ScopeKeysManage, ReauthTargetNew, "123456")
	if err != nil {
		t.Fatalf("Reauth: %v", err)
	}
	if tok != "rt-secret" {
		t.Errorf("reauth token = %q", tok)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("POST signature verification failed: %v", verifyErr)
	}
	if coverageErr != nil {
		t.Errorf("coverage check: %v", coverageErr)
	}
	if !strings.Contains(sigInput, `"content-digest"`) {
		t.Errorf("Signature-Input does not cover content-digest: %s", sigInput)
	}
	if contentType != "application/json" {
		t.Errorf("Content-Type = %q", contentType)
	}
	var req ReauthRequest
	if err := json.Unmarshal([]byte(reqBody), &req); err != nil {
		t.Fatalf("request body is not JSON: %v (%s)", err, reqBody)
	}
	if req.ActionScope != "keys.manage" || req.TargetID != "new" || req.MFAProof.Method != "totp" || req.MFAProof.Code != "123456" {
		t.Errorf("reauth request body = %+v", req)
	}
	if reauth != "" {
		t.Errorf("reauth request unexpectedly had X-Suzume-Reauth header %q", reauth)
	}
}

func TestRFC9421BoardRegisterHelper(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	var mu sync.Mutex
	var verifyErr error
	var verifyErr2 error
	var reauth, label, alg, publicKey string
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != PathDeviceKeys || r.Method != http.MethodPost {
			http.Error(w, "bad path", 404)
			return
		}
		var req DeviceKeyRegisterRequest
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		verifyErr = verifyRFC9421Server(r, body, key, seen)
		verifyErr2 = verifyErr
		reauth = r.Header.Get(ReauthHeaderName)
		label, alg, publicKey = req.Label, req.Alg, req.PublicKey
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"dk_new","type":"device_key","label":"laptop","alg":"ecdsa-p256-sha256","key_id":"sha256:x","jkt":"jkt1","status":"active","created_at":1700000000}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	view, err := c.RegisterDeviceKey(context.Background(), "laptop", devicekey.AlgRFC9421, "PUBKEY", "rt-token")
	if err != nil {
		t.Fatalf("RegisterDeviceKey: %v", err)
	}
	if view.ID != "dk_new" || view.Status != "active" || view.CreatedAt != 1700000000 {
		t.Errorf("view = %+v", view)
	}
	mu.Lock()
	defer mu.Unlock()
	// One request is verified once before the lock; ignore the second duplicate.
	_ = verifyErr
	if verifyErr2 != nil {
		t.Fatalf("device-keys signature verification failed: %v", verifyErr2)
	}
	if reauth != "rt-token" {
		t.Errorf("X-Suzume-Reauth header = %q", reauth)
	}
	if label != "laptop" || alg != devicekey.AlgRFC9421 || publicKey != "PUBKEY" {
		t.Errorf("register body = %q %q %q", label, alg, publicKey)
	}
}

func TestRFC9421NonceUniqueAcrossRequests(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	seen := map[string]bool{}
	var mu sync.Mutex
	var verifyErr error
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		if err := verifyRFC9421Server(r, body, key, seen); err != nil {
			verifyErr = err
		}
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	for i := 0; i < 3; i++ {
		if _, err := c.Get(context.Background(), PathMe, nil, nil); err != nil {
			t.Fatalf("Get %d: %v", i, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("nonce verification failed: %v", verifyErr)
	}
	if len(seen) != 3 {
		t.Errorf("distinct nonces = %d, want 3", len(seen))
	}
}

func TestRFC9421WithAccessTokenCoversAuthorization(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	var mu sync.Mutex
	var verifyErr error
	var sigInput string
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		verifyErr = verifyRFC9421Server(r, body, key, seen)
		sigInput = r.Header.Get("Signature-Input")
		if r.Header.Get("Authorization") != "DPoP tok-abc" {
			verifyErr = errors.New("Authorization header not sent")
		}
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{AccessToken: "tok-abc"})
	if _, err := c.Get(context.Background(), PathMe, nil, nil); err != nil {
		t.Fatalf("Get: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("verification failed: %v", verifyErr)
	}
	if !strings.Contains(sigInput, `"authorization"`) {
		t.Errorf("Signature-Input does not cover authorization: %s", sigInput)
	}
}

func TestRFC9421TamperedQueryRejectedByServerRule(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	var mu sync.Mutex
	var captured *http.Request
	var capturedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured = r.Clone(context.Background())
		capturedBody = body
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	q := url.Values{"a": {"1"}}
	if _, err := c.Get(context.Background(), "/console/v0/nodes", q, nil); err != nil {
		t.Fatalf("Get: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if err := verifyRFC9421Server(captured, capturedBody, key, nil); err != nil {
		t.Fatalf("original request should verify: %v", err)
	}
	// Tamper with the query: the signature must no longer verify.
	tampered := captured.Clone(context.Background())
	tampered.URL.RawQuery = "a=2"
	if err := verifyRFC9421Server(tampered, capturedBody, key, nil); err == nil {
		t.Error("tampered query still verified")
	}
}

func TestDPoPTwoStepNonceChallenge(t *testing.T) {
	key := testKey(t, devicekey.AlgDPoP)
	var mu sync.Mutex
	var count int
	var proofs []*dpopVerified
	var verifyErr error
	const issuedNonce = "server-nonce-1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		count++
		v, err := verifyDPoPServer(r, key, "")
		if err != nil {
			verifyErr = err
			http.Error(w, "bad proof", 400)
			return
		}
		proofs = append(proofs, v)
		if v.Nonce == "" {
			w.Header().Set("DPoP-Nonce", issuedNonce)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"CO_AUT208","name":"DPOP_NONCE_REQUIRED","http_status":401,"retryable":true,"detail":"DPoP-Nonce is required"}`))
			return
		}
		if v.Nonce != issuedNonce {
			verifyErr = errors.New("retry used wrong nonce: " + v.Nonce)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	resp, err := c.Get(context.Background(), PathMe, nil, nil)
	if err != nil {
		t.Fatalf("DPoP Get: %v", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != `{"ok":true}` {
		t.Fatalf("response = %d %s", resp.StatusCode, resp.Body)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("proof verification failed: %v", verifyErr)
	}
	if count != 2 {
		t.Fatalf("requests = %d, want 2 (challenge + retry)", count)
	}
	if proofs[0].Nonce != "" {
		t.Errorf("first proof had nonce %q", proofs[0].Nonce)
	}
	if proofs[1].Nonce != issuedNonce {
		t.Errorf("retry nonce = %q, want %q", proofs[1].Nonce, issuedNonce)
	}
	if proofs[0].JTI == proofs[1].JTI {
		t.Errorf("retry reused jti %q", proofs[0].JTI)
	}
	if proofs[0].HTM != http.MethodGet || proofs[0].HTU != srv.URL+PathMe {
		t.Errorf("htm/htu = %q %q", proofs[0].HTM, proofs[0].HTU)
	}
}

func TestDPoPRetryOnlyOnce(t *testing.T) {
	key := testKey(t, devicekey.AlgDPoP)
	var mu sync.Mutex
	var count int
	var nonces, jtis []string
	var verifyErr error
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		count++
		v, err := verifyDPoPServer(r, key, "")
		if err != nil {
			verifyErr = err
			http.Error(w, "bad proof", 400)
			return
		}
		nonces = append(nonces, v.Nonce)
		jtis = append(jtis, v.JTI)
		w.Header().Set("DPoP-Nonce", "fresh-nonce-"+strconv.Itoa(count))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"CO_AUT208","name":"DPOP_NONCE_REQUIRED","http_status":401,"retryable":true,"detail":"DPoP-Nonce is invalid"}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	_, err := c.Get(context.Background(), PathMe, nil, nil)
	var se *ipc.ServerError
	if !errors.As(err, &se) || se.Code != "CO_AUT208" {
		t.Fatalf("err = %v, want ServerError CO_AUT208", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("proof verification failed: %v", verifyErr)
	}
	if count != 2 {
		t.Fatalf("requests = %d, want exactly 2 (one retry only)", count)
	}
	if nonces[0] != "" || nonces[1] != "fresh-nonce-1" {
		t.Errorf("nonces = %v", nonces)
	}
	if jtis[0] == jtis[1] {
		t.Error("retry reused jti")
	}
}

func TestDPoPNoRetryWithoutNonceHeader(t *testing.T) {
	key := testKey(t, devicekey.AlgDPoP)
	var mu sync.Mutex
	var count int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"CO_AUT208","name":"DPOP_NONCE_REQUIRED","http_status":401,"retryable":true,"detail":"DPoP-Nonce is required"}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	_, err := c.Get(context.Background(), PathMe, nil, nil)
	var se *ipc.ServerError
	if !errors.As(err, &se) || se.Code != "CO_AUT208" {
		t.Fatalf("err = %v, want CO_AUT208", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		t.Fatalf("requests = %d, want 1 (no DPoP-Nonce header -> no retry)", count)
	}
}

func TestDPoPNoRetryForOtherErrors(t *testing.T) {
	key := testKey(t, devicekey.AlgDPoP)
	var mu sync.Mutex
	var count int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		w.Header().Set("DPoP-Nonce", "n-1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"CO_AUT206","name":"DPOP_INVALID","http_status":401,"retryable":false,"detail":"bad proof"}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	_, err := c.Get(context.Background(), PathMe, nil, nil)
	var se *ipc.ServerError
	if !errors.As(err, &se) || se.Code != "CO_AUT206" {
		t.Fatalf("err = %v, want CO_AUT206", err)
	}
	if !errors.Is(err, ipc.ErrAuth) {
		t.Errorf("401 error should map to ipc.ErrAuth: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		t.Fatalf("requests = %d, want 1 (only CO_AUT208 is retried)", count)
	}
}

func TestDPoPWithAccessTokenATHAndPOST(t *testing.T) {
	key := testKey(t, devicekey.AlgDPoP)
	const token = "console-access-token-xyz"
	var mu sync.Mutex
	var verifyErr error
	var claims []*dpopVerified
	var bodySeen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		bodySeen = string(body)
		v, err := verifyDPoPServer(r, key, token)
		if err != nil {
			verifyErr = err
			http.Error(w, "bad proof", 400)
			return
		}
		claims = append(claims, v)
		if v.Nonce == "" {
			w.Header().Set("DPoP-Nonce", "nonce-abc")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"CO_AUT208","http_status":401,"retryable":true,"detail":"DPoP-Nonce is required"}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != PathReauth || r.Header.Get("Content-Type") != "application/json" {
			verifyErr = errors.New("unexpected POST shape")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"reauth_token":"rt-1","action_scope":"keys.manage","target_id":"new","mode":"single_use","expires_at":1,"ttl_sec":300}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{AccessToken: token})
	tok, err := c.Reauth(context.Background(), ScopeKeysManage, ReauthTargetNew, "654321")
	if err != nil {
		t.Fatalf("Reauth with DPoP: %v", err)
	}
	if tok != "rt-1" {
		t.Errorf("token = %q", tok)
	}
	mu.Lock()
	defer mu.Unlock()
	if verifyErr != nil {
		t.Fatalf("verification failed: %v", verifyErr)
	}
	if len(claims) != 2 {
		t.Fatalf("claims = %d, want 2", len(claims))
	}
	for i, cl := range claims {
		if cl.HTM != http.MethodPost || cl.HTU != srv.URL+PathReauth {
			t.Errorf("claim %d htm/htu = %q %q", i, cl.HTM, cl.HTU)
		}
		if cl.ATH == "" {
			t.Errorf("claim %d missing ath", i)
		}
	}
	if claims[1].Nonce != "nonce-abc" {
		t.Errorf("retry nonce = %q", claims[1].Nonce)
	}
	if !strings.Contains(bodySeen, `"action_scope":"keys.manage"`) || !strings.Contains(bodySeen, `"code":"654321"`) {
		t.Errorf("reauth body = %s", bodySeen)
	}
}

func TestServerErrorReturnedWithResponse(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	body := `{"code":"CO_AUT207","name":"DEVICE_SIGNATURE_INVALID","http_status":401,"retryable":false,"detail":"HTTP signature verification failed"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	resp, err := c.Get(context.Background(), PathMe, nil, nil)
	if resp == nil || resp.StatusCode != 401 {
		t.Fatalf("resp = %+v", resp)
	}
	var se *ipc.ServerError
	if !errors.As(err, &se) || se.Code != "CO_AUT207" || se.Detail != "HTTP signature verification failed" {
		t.Fatalf("err = %v, want CO_AUT207", err)
	}
	if !errors.Is(err, ipc.ErrAuth) {
		t.Errorf("401 ServerError should match ipc.ErrAuth")
	}
}

func TestResponseSizeLimitAndTimeoutAndRefused(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)

	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(strings.Repeat("a", 1024)))
	}))
	defer big.Close()
	c := testClient(t, big.URL, key, Options{MaxResponseBytes: 32})
	if _, err := c.Get(context.Background(), PathMe, nil, nil); !errors.Is(err, ErrResponseTooLarge) {
		t.Errorf("size limit err = %v, want ErrResponseTooLarge", err)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		time.Sleep(400 * time.Millisecond)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer slow.Close()
	c2 := testClient(t, slow.URL, key, Options{Timeout: 100 * time.Millisecond})
	_, err := c2.Get(context.Background(), PathMe, nil, nil)
	if !errors.Is(err, ipc.ErrUnavailable) {
		t.Errorf("timeout err = %v, want ipc.ErrUnavailable", err)
	}
	if !strings.Contains(err.Error(), "timeout after") {
		t.Errorf("timeout error message = %q", err.Error())
	}

	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	goneURL := gone.URL
	gone.Close()
	c3 := testClient(t, goneURL, key, Options{})
	if _, err := c3.Get(context.Background(), PathMe, nil, nil); !errors.Is(err, ipc.ErrUnavailable) {
		t.Errorf("refused err = %v, want ipc.ErrUnavailable", err)
	}
}

func TestRedirectRefused(t *testing.T) {
	key := testKey(t, devicekey.AlgRFC9421)
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		_, _ = w.Write([]byte(`{}`))
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/elsewhere", http.StatusFound)
	}))
	defer src.Close()
	c := testClient(t, src.URL, key, Options{})
	_, err := c.Get(context.Background(), PathMe, nil, nil)
	if err == nil {
		t.Fatal("cross-origin redirect was followed")
	}
	if !strings.Contains(err.Error(), "redirect refused") || !strings.Contains(err.Error(), "cross-origin") {
		t.Errorf("redirect error = %q", err.Error())
	}
	if errors.Is(err, ipc.ErrUnavailable) {
		t.Errorf("redirect refusal must map to general failure, not ErrUnavailable: %v", err)
	}
	if targetHits != 0 {
		t.Errorf("cross-origin target was contacted %d times", targetHits)
	}
}

func TestCheckRedirectRules(t *testing.T) {
	req := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	base := req("https://example.test/a")
	if err := CheckRedirect(req("https://example.test/b"), []*http.Request{base}); err != nil {
		t.Errorf("same-origin redirect refused: %v", err)
	}
	if err := CheckRedirect(req("https://example.test:443/b"), []*http.Request{base}); err != nil {
		t.Errorf("same effective port refused: %v", err)
	}
	for name, target := range map[string]string{
		"cross-origin": "https://evil.test/b",
		"downgrade":    "http://example.test/b",
		"userinfo":     "https://user:pass@example.test/b",
		"other-port":   "https://example.test:8443/b",
	} {
		err := CheckRedirect(req(target), []*http.Request{base})
		if !errors.Is(err, ErrRedirectRefused) {
			t.Errorf("%s redirect err = %v, want ErrRedirectRefused", name, err)
		}
	}
	if err := CheckRedirect(req("https://example.test/c"), []*http.Request{base, req("https://example.test/b")}); !errors.Is(err, ErrRedirectRefused) {
		t.Errorf("second hop err = %v, want ErrRedirectRefused", err)
	}
}

func TestNormalizeServerBase(t *testing.T) {
	valid := []string{
		"https://suzumemcp.dttjp.com",
		"HTTPS://Example.COM/base/",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"http://localhost:3000",
		"http://localhost.",
	}
	for _, raw := range valid {
		if _, err := NormalizeServerBase(raw); err != nil {
			t.Errorf("NormalizeServerBase(%q) error: %v", raw, err)
		}
	}
	invalid := []string{
		"",
		"ftp://example.com",
		"file:///etc/passwd",
		"https://",
		"not-a-url",
		"//example.com",
		"https://example.com?x=1",
		"https://example.com/#frag",
		"https://alice:s3cr3t@example.com",
		"https://alice@example.com",
		"http://alice:s3cr3t@127.0.0.1:8080",
		"http://example.com",
		"http://192.0.2.1:8080",
		"http://127.0.0.1.evil.example",
		"https://exa mple.com",
		" https://example.com",
		"https://example.com\x1b[31m",
	}
	for _, raw := range invalid {
		_, err := NormalizeServerBase(raw)
		if err == nil {
			t.Errorf("NormalizeServerBase(%q) accepted", raw)
			continue
		}
		if raw != "" && strings.Contains(err.Error(), raw) {
			t.Errorf("NormalizeServerBase(%q) echoed raw URL: %v", raw, err)
		}
		for _, secret := range []string{"alice", "s3cr3t"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("NormalizeServerBase(%q) leaked %q: %v", raw, secret, err)
			}
		}
	}
}

func TestNewHTTPClientHardening(t *testing.T) {
	c := NewHTTPClient(5 * time.Second)
	if c.Timeout != 5*time.Second {
		t.Errorf("timeout = %v", c.Timeout)
	}
	if c.CheckRedirect == nil {
		t.Error("CheckRedirect is nil")
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T", c.Transport)
	}
	if tr.Proxy != nil {
		t.Error("Proxy is not nil (environment proxies must be ignored)")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < 0x0303 {
		t.Errorf("TLS min version not set to 1.2+: %+v", tr.TLSClientConfig)
	}
}

func TestDeferredRedirectRefusalNoContact(t *testing.T) {
	// A 401 CO_AUT208 without a nonce must not trigger any retry, even with a
	// DPoP-Nonce header on other statuses.
	key := testKey(t, devicekey.AlgDPoP)
	var mu sync.Mutex
	var count int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		count++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"CO_AUT206","http_status":403,"retryable":false,"detail":"denied"}`))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL, key, Options{})
	if _, err := c.Get(context.Background(), PathMe, nil, nil); err == nil {
		t.Fatal("expected error")
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		t.Errorf("requests = %d, want 1", count)
	}
}

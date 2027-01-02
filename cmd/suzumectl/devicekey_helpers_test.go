package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/console-cli/internal/devicekey"
)

func testKeyDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "keys")
}

func testDeviceKey(t *testing.T, dir, alg, label string) *devicekey.Key {
	t.Helper()
	k, err := devicekey.Generate(dir, devicekey.GenerateOptions{Alg: alg, Label: label})
	if err != nil {
		t.Fatalf("Generate(%s): %v", alg, err)
	}
	loaded, err := devicekey.Load(dir, k.Meta.Name)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return loaded
}

func testPubFromKey(k *devicekey.Key) *ecdsa.PublicKey {
	spki, _ := base64.StdEncoding.DecodeString(k.Meta.PublicKey)
	pubAny, _ := x509.ParsePKIXPublicKey(spki)
	pub, _ := pubAny.(*ecdsa.PublicKey)
	return pub
}

func parseTestSigInput(header string) (label, compsText, paramsText string, comps []string, params map[string]string, ok bool) {
	if strings.Contains(header, ",") {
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
			params[key] = val
		}
	}
	return label, compsText, paramsText, comps, params, true
}

func parseTestSigValue(header, wantLabel string) ([]byte, bool) {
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

// verifyTestRFC9421 checks a signed Console request the way SuzumeMCP/server
// does (raw r||s 64B, tag suzume-console, coverage rules, Content-Digest).
func verifyTestRFC9421(r *http.Request, body []byte, k *devicekey.Key) (map[string]string, error) {
	if r.Header.Get("Cookie") != "" {
		return nil, errors.New("request must not carry a Cookie")
	}
	if r.Header.Get("DPoP") != "" {
		return nil, errors.New("request must not carry a DPoP header")
	}
	input := r.Header.Get("Signature-Input")
	sigHeader := r.Header.Get("Signature")
	if input == "" || sigHeader == "" {
		return nil, errors.New("missing Signature-Input or Signature")
	}
	label, compsText, paramsText, comps, params, ok := parseTestSigInput(input)
	if !ok {
		return nil, errors.New("malformed Signature-Input")
	}
	sig, ok := parseTestSigValue(sigHeader, label)
	if !ok || len(sig) != 64 {
		return nil, errors.New("Signature is not base64 raw r||s 64 bytes")
	}
	if params["alg"] != devicekey.AlgRFC9421 || params["tag"] != "suzume-console" {
		return nil, errors.New("bad alg or tag")
	}
	if params["keyid"] != k.Meta.KeyID {
		return nil, errors.New("bad keyid")
	}
	if len(params["nonce"]) < 16 {
		return nil, errors.New("bad nonce")
	}
	created, err := strconv.ParseInt(params["created"], 10, 64)
	if err != nil || created < time.Now().Unix()-60 || created > time.Now().Unix()+60 {
		return nil, errors.New("bad created")
	}
	covered := map[string]bool{}
	for _, c := range comps {
		covered[c] = true
	}
	if !covered["@method"] || !covered["@authority"] || !covered["@path"] {
		return nil, errors.New("mandatory covered component missing")
	}
	if r.URL.RawQuery != "" && !covered["@query"] {
		return nil, errors.New("@query not covered")
	}
	if r.Header.Get("Authorization") != "" && !covered["authorization"] {
		return nil, errors.New("authorization not covered")
	}
	if len(body) > 0 {
		if !covered["content-digest"] {
			return nil, errors.New("content-digest not covered")
		}
		sum := sha256.Sum256(body)
		if r.Header.Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":" {
			return nil, errors.New("Content-Digest mismatch")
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
			return nil, errors.New("covered component has no value: " + c)
		}
		base.WriteString(`"` + c + `": ` + v + "\n")
	}
	base.WriteString(`"@signature-params": ` + compsText + paramsText)
	digest := sha256.Sum256([]byte(base.String()))
	if !ecdsa.Verify(testPubFromKey(k), digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("HTTP signature verification failed")
	}
	return params, nil
}

type testDPoPInfo struct {
	JTI   string
	HTM   string
	HTU   string
	IAT   int64
	Nonce string
	ATH   string
}

type testDPoPClaims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	Nonce string `json:"nonce"`
	ATH   string `json:"ath"`
}

// verifyTestDPoP checks a DPoP proof the way SuzumeMCP/server does.
func verifyTestDPoP(r *http.Request, k *devicekey.Key) (*testDPoPInfo, error) {
	if r.Header.Get("Cookie") != "" {
		return nil, errors.New("request must not carry a Cookie")
	}
	if r.Header.Get("Signature-Input") != "" || r.Header.Get("Signature") != "" {
		return nil, errors.New("DPoP request must not carry RFC 9421 headers")
	}
	proof := r.Header.Get("DPoP")
	if proof == "" {
		return nil, errors.New("missing DPoP header")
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
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Typ != "dpop+jwt" || hdr.Alg != "ES256" {
		return nil, errors.New("bad DPoP header")
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(hdr.JWK, &all); err != nil {
		return nil, errors.New("bad jwk")
	}
	for _, forbidden := range []string{"d", "k", "p", "q", "dp", "dq", "qi", "oth"} {
		if _, present := all[forbidden]; present {
			return nil, errors.New("jwk carries private parameter")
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
	if err != nil || len(x) != 32 {
		return nil, errors.New("bad jwk x")
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(y) != 32 {
		return nil, errors.New("bad jwk y")
	}
	pub := &ecdsa.PublicKey{Curve: testPubFromKey(k).Curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	want := testPubFromKey(k)
	if pub.X.Cmp(want.X) != 0 || pub.Y.Cmp(want.Y) != 0 {
		return nil, errors.New("jwk does not match the registered key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("DPoP signature is not raw r||s 64 bytes")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("DPoP signature verification failed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("payload base64url invalid")
	}
	var claims testDPoPClaims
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
	if claims.IAT < time.Now().Unix()-60 || claims.IAT > time.Now().Unix()+60 {
		return nil, errors.New("iat outside ±60s")
	}
	return &testDPoPInfo{JTI: claims.JTI, HTM: claims.HTM, HTU: claims.HTU, IAT: claims.IAT, Nonce: claims.Nonce, ATH: claims.ATH}, nil
}

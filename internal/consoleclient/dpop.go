package consoleclient

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"net/http"
	"net/url"
)

// dpopJWK is the public EC P-256 JWK of a DPoP proof. Only public parameters
// are emitted; the server rejects any JWK carrying private parameters.
type dpopJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type dpopHeader struct {
	Typ string  `json:"typ"`
	Alg string  `json:"alg"`
	JWK dpopJWK `json:"jwk"`
}

type dpopClaims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	Nonce string `json:"nonce,omitempty"`
	ATH   string `json:"ath,omitempty"`
}

// signDPoP attaches a DPoP proof JWT (typ dpop+jwt, alg ES256, public P-256
// JWK, raw r||s 64-byte signature) to req. nonce is the server-issued
// DPoP-Nonce supplied on the retry after 401 CO_AUT208 (empty on the first
// attempt). A fresh jti is generated for every proof.
func (c *Client) signDPoP(req *http.Request, nonce string) error {
	priv := c.key.ECDSAPrivateKey()
	if priv == nil {
		return stderrors.New("device key has no private key")
	}
	x := base64.RawURLEncoding.EncodeToString(padP256(priv.PublicKey.X.Bytes()))
	y := base64.RawURLEncoding.EncodeToString(padP256(priv.PublicKey.Y.Bytes()))
	hdr := dpopHeader{
		Typ: "dpop+jwt",
		Alg: "ES256",
		JWK: dpopJWK{Kty: "EC", Crv: "P-256", X: x, Y: y},
	}
	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return fmt.Errorf("encode DPoP header: %w", err)
	}
	jtiBytes, err := c.randomBytes(16)
	if err != nil {
		return fmt.Errorf("generate DPoP jti: %w", err)
	}
	claims := dpopClaims{
		JTI:   base64.RawURLEncoding.EncodeToString(jtiBytes),
		HTM:   req.Method,
		HTU:   dpopHTU(req.URL),
		IAT:   c.now().Unix(),
		Nonce: nonce,
	}
	if c.accessToken != "" {
		// RFC 9449 defines ath as base64url(SHA-256(access token)); this is a
		// protocol binding, never password storage.
		// codeql[go/weak-sensitive-data-hashing]
		athSum := sha256.Sum256([]byte(c.accessToken))
		claims.ATH = base64.RawURLEncoding.EncodeToString(athSum[:])
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return fmt.Errorf("encode DPoP claims: %w", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sum := sha256.Sum256([]byte(input))
	rawSig, err := c.signP256(sum[:])
	if err != nil {
		return err
	}
	req.Header.Set("DPoP", input+"."+base64.RawURLEncoding.EncodeToString(rawSig))
	return nil
}

// dpopHTU builds the htu claim: scheme://host/path with no query or fragment.
func dpopHTU(u *url.URL) string {
	if u == nil {
		return ""
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return u.Scheme + "://" + u.Host + p
}

func padP256(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

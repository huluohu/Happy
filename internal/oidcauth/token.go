package oidcauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"time"
)

type jwk struct {
	Kty string   `json:"kty"`
	Kid string   `json:"kid"`
	Alg string   `json:"alg"`
	Use string   `json:"use"`
	Ops []string `json:"key_ops"`
	Crv string   `json:"crv"`
	X   string   `json:"x"`
	Y   string   `json:"y"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	D   string   `json:"d"`
	K   string   `json:"k"`
}

func decodePart(s string, max int) ([]byte, error) {
	if s == "" || len(s) > max*2 || strings.Contains(s, "=") {
		return nil, ErrInvalid
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	if e != nil || len(b) > max {
		return nil, ErrInvalid
	}
	return b, nil
}
func (c *Client) verify(ctx context.Context, token, nonce string) (VerifiedIdentity, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return VerifiedIdentity{}, ErrInvalid
	}
	header, e := decodePart(parts[0], 2048)
	if e != nil {
		return VerifiedIdentity{}, e
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	// Protected header extensions that alter key selection or signing semantics
	// are not supported. Never fetch jku/x5u or honor attacker-provided keys.
	var fields map[string]json.RawMessage
	if strictDecode(header, &fields) != nil {
		return VerifiedIdentity{}, ErrInvalid
	}
	for k := range fields {
		if k != "alg" && k != "kid" && k != "typ" {
			return VerifiedIdentity{}, ErrInvalid
		}
	}
	if strictDecode(header, &h) != nil || !contains(c.cfg.Algorithms, h.Alg) || h.Kid == "" || len(h.Kid) > 128 || (h.Typ != "" && h.Typ != "JWT") {
		return VerifiedIdentity{}, ErrInvalid
	}
	sig, e := decodePart(parts[2], 1024)
	if e != nil {
		return VerifiedIdentity{}, e
	}
	signed := []byte(parts[0] + "." + parts[1])
	valid := false
	for attempt := 0; attempt < 2; attempt++ {
		keys, e := c.getKeys(ctx, attempt == 1)
		if e != nil {
			return VerifiedIdentity{}, e
		}
		for _, k := range keys {
			if k.Kid == h.Kid && k.verify(h.Alg, signed, sig) {
				valid = true
				break
			}
		}
		if valid {
			break
		}
	}
	if !valid {
		return VerifiedIdentity{}, ErrInvalid
	}
	body, e := decodePart(parts[1], 24576)
	if e != nil {
		return VerifiedIdentity{}, e
	}
	var claims struct {
		Issuer            string          `json:"iss"`
		Subject           string          `json:"sub"`
		Audience          json.RawMessage `json:"aud"`
		AZP               json.RawMessage `json:"azp"`
		Expiry            int64           `json:"exp"`
		Issued            int64           `json:"iat"`
		NotBefore         int64           `json:"nbf"`
		Nonce             string          `json:"nonce"`
		Email             string          `json:"email"`
		EmailVerified     bool            `json:"email_verified"`
		Name              string          `json:"name"`
		PreferredUsername string          `json:"preferred_username"`
	}
	if strictDecode(body, &claims) != nil {
		return VerifiedIdentity{}, ErrInvalid
	}
	now := c.now().Unix()
	if claims.Issuer != c.cfg.Issuer || claims.Subject == "" || len(claims.Subject) > 255 || claims.Expiry <= now || claims.Issued <= 0 || claims.Issued > now+30 || claims.Issued < now-600 || claims.Expiry <= claims.Issued || claims.Expiry > now+86400 || claims.NotBefore > now+30 || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 {
		return VerifiedIdentity{}, ErrInvalid
	}
	for _, r := range claims.Subject {
		if r < 0x21 || r > 0x7e {
			return VerifiedIdentity{}, ErrInvalid
		}
	}
	var audiences []string
	var one string
	if json.Unmarshal(claims.Audience, &one) == nil {
		audiences = []string{one}
	} else if json.Unmarshal(claims.Audience, &audiences) != nil {
		return VerifiedIdentity{}, ErrInvalid
	}
	azp := ""
	if len(claims.AZP) > 0 {
		if json.Unmarshal(claims.AZP, &azp) != nil || azp != c.cfg.ClientID {
			return VerifiedIdentity{}, ErrInvalid
		}
	}
	if len(audiences) == 0 || len(audiences) > 16 || !contains(audiences, c.cfg.ClientID) || (len(claims.AZP) > 0 && azp != c.cfg.ClientID) || (len(audiences) > 1 && azp != c.cfg.ClientID) {
		return VerifiedIdentity{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, a := range audiences {
		if a == "" || seen[a] {
			return VerifiedIdentity{}, ErrInvalid
		}
		seen[a] = true
	}
	if len(claims.Email) > 1024 || len(claims.Name) > 1024 || len(claims.PreferredUsername) > 1024 {
		return VerifiedIdentity{}, ErrInvalid
	}
	return VerifiedIdentity{issuer: claims.Issuer, subject: claims.Subject, provider: c.cfg.ProviderID, claims: Claims{Email: claims.Email, EmailVerified: claims.EmailVerified, Name: claims.Name, PreferredUsername: claims.PreferredUsername, IssuedAt: time.Unix(claims.Issued, 0), ExpiresAt: time.Unix(claims.Expiry, 0)}}, nil
}
func (c *Client) getKeys(ctx context.Context, force bool) ([]jwk, error) {
	c.keysMu.Lock()
	revision := c.keysRevision
	if !force && c.now().Before(c.keysUntil) && len(c.keys) > 0 {
		keys := c.keys
		c.keysMu.Unlock()
		return keys, nil
	}
	c.keysMu.Unlock()
	// Coordination must itself honor cancellation. Never hold a mutex across
	// another browser's remote request, even when coalescing key refreshes.
	select {
	case c.keysFetch <- struct{}{}:
	case <-ctx.Done():
		return nil, ErrInvalid
	}
	defer func() { <-c.keysFetch }()
	if ctx.Err() != nil {
		return nil, ErrInvalid
	}
	c.keysMu.Lock()
	if (!force || c.keysRevision != revision) && c.now().Before(c.keysUntil) && len(c.keys) > 0 {
		keys := c.keys
		c.keysMu.Unlock()
		return keys, nil
	}
	c.keysMu.Unlock()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.JWKSURI, nil)
	if e != nil {
		return nil, ErrInvalid
	}
	raw, e := c.fetch(req)
	if e != nil {
		return nil, e
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if strictDecode(raw, &set) != nil || len(set.Keys) == 0 || len(set.Keys) > 64 {
		return nil, ErrInvalid
	}
	seen := map[string]bool{}
	for _, k := range set.Keys {
		if k.Kid == "" || len(k.Kid) > 128 || seen[k.Kid] || k.D != "" || k.K != "" {
			return nil, ErrInvalid
		}
		seen[k.Kid] = true
	}
	// Never publish canceled responses into the reusable key cache.
	if ctx.Err() != nil {
		return nil, ErrInvalid
	}
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	c.keys = set.Keys
	c.keysRevision++
	c.keysUntil = c.now().Add(time.Minute)
	return c.keys, nil
}
func (k jwk) verify(alg string, message, sig []byte) bool {
	if k.Alg != "" && k.Alg != alg {
		return false
	}
	if k.Use != "" && k.Use != "sig" {
		return false
	}
	if k.Ops != nil && (len(k.Ops) != 1 || k.Ops[0] != "verify") {
		return false
	}
	switch alg {
	case "EdDSA":
		x, e := decodePart(k.X, 32)
		return e == nil && len(x) == 32 && k.Kty == "OKP" && k.Crv == "Ed25519" && ed25519.Verify(ed25519.PublicKey(x), message, sig)
	case "RS256":
		if k.Kty != "RSA" {
			return false
		}
		n, e := decodePart(k.N, 1024)
		if e != nil || len(n) < 256 || n[0] == 0 {
			return false
		}
		exp, e := decodePart(k.E, 4)
		if e != nil || len(exp) == 0 || exp[0] == 0 {
			return false
		}
		v := new(big.Int).SetBytes(exp)
		if !v.IsInt64() || v.Int64() < 3 || v.Int64() > 2147483647 || v.Int64()%2 == 0 {
			return false
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(v.Int64())}
		if key.N.BitLen() < 2048 || key.N.BitLen() > 8192 {
			return false
		}
		h := sha256.Sum256(message)
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, h[:], sig) == nil
	case "ES256":
		if k.Kty != "EC" || k.Crv != "P-256" || len(sig) != 64 {
			return false
		}
		x, e := decodePart(k.X, 32)
		if e != nil || len(x) != 32 {
			return false
		}
		y, e := decodePart(k.Y, 32)
		if e != nil || len(y) != 32 {
			return false
		}
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !key.Curve.IsOnCurve(key.X, key.Y) {
			return false
		}
		h := sha256.Sum256(message)
		return ecdsa.Verify(key, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

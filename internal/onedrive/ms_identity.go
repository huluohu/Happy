package onedrive

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

var msAccountID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func signedPart(encoded string, limit int) ([]byte, error) {
	if encoded == "" || len(encoded) > 2*limit || strings.Contains(encoded, "=") {
		return nil, ErrConsent
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if e != nil || len(raw) > limit {
		return nil, ErrConsent
	}
	return raw, nil
}
func identityObject(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return nil, ErrConsent
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	top, e := d.Token()
	if e != nil || top != json.Delim('{') {
		return nil, ErrConsent
	}
	result := map[string]json.RawMessage{}
	seen := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		name, ok := k.(string)
		if e != nil || !ok || name == "" || len(name) > 128 || seen[strings.ToLower(name)] || len(seen) >= 64 {
			return nil, ErrConsent
		}
		seen[strings.ToLower(name)] = true
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, ErrConsent
		}
		result[name] = v
	}
	if end, e := d.Token(); e != nil || end != json.Delim('}') {
		return nil, ErrConsent
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, ErrConsent
	}
	return result, nil
}
func identityString(obj map[string]json.RawMessage, name string) string {
	var s string
	if json.Unmarshal(obj[name], &s) != nil {
		return ""
	}
	return s
}
func identityTime(obj map[string]json.RawMessage, name string) int64 {
	var seconds int64
	if json.Unmarshal(obj[name], &seconds) != nil {
		return 0
	}
	return seconds
}
func (o *pairedOAuth) keyForIdentity(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, o.keys, nil)
	if e != nil {
		return nil, ErrConsent
	}
	resp, e := o.client.Do(req)
	if e != nil {
		return nil, ErrConsent
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, ErrConsent
	}
	data, e := boundedRead(resp.Body, 256<<10)
	if e != nil {
		return nil, ErrConsent
	}
	obj, e := identityObject(data)
	if e != nil {
		return nil, ErrConsent
	}
	var entries []json.RawMessage
	if json.Unmarshal(obj["keys"], &entries) != nil || len(entries) < 1 || len(entries) > 64 {
		return nil, ErrConsent
	}
	var pub *rsa.PublicKey
	seen := map[string]bool{}
	for _, entry := range entries {
		fields, e := identityObject(entry)
		if e != nil {
			return nil, ErrConsent
		}
		k := identityString(fields, "kid")
		if k == "" || len(k) > 150 || seen[k] {
			return nil, ErrConsent
		}
		seen[k] = true
		for _, private := range []string{"d", "k", "p", "q", "dp", "dq", "qi", "oth"} {
			if _, ok := fields[private]; ok {
				return nil, ErrConsent
			}
		}
		if k != kid {
			continue
		}
		issuer := identityString(fields, "issuer")
		if issuer != microsoftConsumerIssuer && issuer != "https://login.microsoftonline.com/{tenantid}/v2.0" {
			return nil, ErrConsent
		}
		if identityString(fields, "kty") != "RSA" || identityString(fields, "use") != "sig" {
			return nil, ErrConsent
		}
		if _, ok := fields["alg"]; ok && identityString(fields, "alg") != "RS256" {
			return nil, ErrConsent
		}
		n, e := signedPart(identityString(fields, "n"), 512)
		if e != nil {
			return nil, ErrConsent
		}
		modulus := new(big.Int).SetBytes(n)
		exponent, e := signedPart(identityString(fields, "e"), 8)
		if e != nil || !bytes.Equal(exponent, []byte{1, 0, 1}) || modulus.BitLen() < 2048 || modulus.BitLen() > 4096 || modulus.Bit(0) == 0 {
			return nil, ErrConsent
		}
		pub = &rsa.PublicKey{N: modulus, E: 65537}
	}
	if pub == nil {
		return nil, ErrConsent
	}
	return pub, nil
}
func (o *pairedOAuth) verifyIdentity(ctx context.Context, token, access, nonce string, now time.Time) (string, time.Time, error) {
	bad := func() (string, time.Time, error) { return "", time.Time{}, ErrConsent }
	if len(token) > 32768 || len(nonce) != 43 {
		return bad()
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return bad()
	}
	header, e := signedPart(parts[0], 2048)
	if e != nil {
		return bad()
	}
	h, e := identityObject(header)
	if e != nil || identityString(h, "alg") != "RS256" {
		return bad()
	}
	for field := range h {
		if field != "alg" && field != "kid" && field != "typ" {
			return bad()
		}
	}
	if _, ok := h["typ"]; ok && identityString(h, "typ") != "JWT" {
		return bad()
	}
	kid := identityString(h, "kid")
	if !idPattern.MatchString(kid) {
		return bad()
	}
	raw, e := signedPart(parts[1], 24576)
	if e != nil {
		return bad()
	}
	sig, e := signedPart(parts[2], 512)
	if e != nil {
		return bad()
	}
	claims, e := identityObject(raw)
	if e != nil {
		return bad()
	}
	if identityString(claims, "iss") != microsoftConsumerIssuer || identityString(claims, "tid") != microsoftConsumerTenant ||
		identityString(claims, "aud") != o.app || identityString(claims, "ver") != "2.0" ||
		subtle.ConstantTimeCompare([]byte(identityString(claims, "nonce")), []byte(nonce)) != 1 {
		return bad()
	}
	subject, oid := identityString(claims, "sub"), identityString(claims, "oid")
	if !msAccountID.MatchString(oid) || oid == "00000000-0000-0000-0000-000000000000" || !tokenPattern.MatchString(subject) || len(subject) > 255 {
		return bad()
	}
	if _, ok := claims["azp"]; ok && identityString(claims, "azp") != o.app {
		return bad()
	}
	issued, expires, seconds := identityTime(claims, "iat"), identityTime(claims, "exp"), now.Unix()
	if issued < seconds-600 || issued > seconds+30 || expires <= seconds || expires <= issued || expires > seconds+86400 {
		return bad()
	}
	if _, ok := claims["nbf"]; ok {
		nbf := identityTime(claims, "nbf")
		if nbf < 1 || nbf > seconds+30 {
			return bad()
		}
	}
	if _, ok := claims["at_hash"]; ok {
		sum := sha256.Sum256([]byte(access))
		expected := base64.RawURLEncoding.EncodeToString(sum[:16])
		if subtle.ConstantTimeCompare([]byte(identityString(claims, "at_hash")), []byte(expected)) != 1 {
			return bad()
		}
	}
	key, e := o.keyForIdentity(ctx, kid)
	if e != nil {
		return bad()
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		return bad()
	}
	return oid, time.Unix(expires, 0), nil
}

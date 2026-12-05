package acmeissuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"reflect"
)

type fixedWire struct {
	account, leaf []byte
	names         []string
	terms, kid    string
	nonces        map[string]bool
}

func fixedB64(s string) ([]byte, error) {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	if e != nil || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, ErrDenied
	}
	return b, nil
}
func fixedKeys(m map[string]json.RawMessage, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}
func validateFixedCSR(raw, leaf []byte, names []string) error {
	c, e := x509.ParseCertificateRequest(raw)
	if e != nil || c.CheckSignature() != nil || c.SignatureAlgorithm != x509.ECDSAWithSHA256 || !bytes.Equal(c.RawSubjectPublicKeyInfo, leaf) || !reflect.DeepEqual(c.DNSNames, names) || len(c.IPAddresses) > 0 || len(c.EmailAddresses) > 0 || len(c.URIs) > 0 || len(c.Subject.Names) > 0 || len(c.Extensions) != 1 || !c.Extensions[0].Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) || len(c.Attributes) > 1 {
		return ErrDenied
	}
	for _, a := range c.Attributes {
		if !a.Type.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}) {
			return ErrDenied
		}
	}
	return nil
}
func (w *fixedWire) validate(r *http.Request, role string) error {
	if r.Method != "POST" {
		if r.Body != nil && r.Body != http.NoBody {
			return ErrDenied
		}
		return nil
	}
	if nilEffectValue(r.Body) || r.Header.Get("Content-Type") != "application/jose+json" {
		return ErrDenied
	}
	// Validate the actual outbound stream, not an unrelated GetBody callback.
	// The fixed SDK supplies a bounded in-memory request. No caller callback is
	// trusted to describe the bytes which the transport will send.
	raw, e := io.ReadAll(io.LimitReader(r.Body, 65537))
	_ = r.Body.Close()
	if e != nil || len(raw) > 65536 {
		return ErrDenied
	}
	env, e := strictObject(raw)
	if e != nil || !fixedKeys(env, "protected", "payload", "signature") {
		return ErrDenied
	}
	for _, name := range []string{"protected", "payload", "signature"} {
		var value *string
		if json.Unmarshal(env[name], &value) != nil || value == nil {
			return ErrDenied
		}
	}
	protected, payload, signature := stringField(env, "protected"), stringField(env, "payload"), stringField(env, "signature")
	h, e := fixedB64(protected)
	if e != nil {
		return ErrDenied
	}
	p, e := strictObject(h)
	if e != nil {
		return ErrDenied
	}
	nonce := stringField(p, "nonce")
	if stringField(p, "alg") != "ES256" || stringField(p, "url") != r.URL.String() || !w.nonces[nonce] {
		return ErrDenied
	}
	account, e := x509.ParsePKIXPublicKey(w.account)
	if e != nil {
		return ErrDenied
	}
	pub, ok := account.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return ErrDenied
	}
	if role == "account-create" {
		if w.kid != "" || !fixedKeys(p, "alg", "url", "nonce", "jwk") {
			return ErrDenied
		}
		j, e := strictObject(p["jwk"])
		if e != nil || !fixedKeys(j, "kty", "crv", "x", "y") || stringField(j, "kty") != "EC" || stringField(j, "crv") != "P-256" {
			return ErrDenied
		}
		x, xe := fixedB64(stringField(j, "x"))
		y, ye := fixedB64(stringField(j, "y"))
		if xe != nil || ye != nil || len(x) != 32 || len(y) != 32 || !bytes.Equal(x, pub.X.FillBytes(make([]byte, 32))) || !bytes.Equal(y, pub.Y.FillBytes(make([]byte, 32))) {
			return ErrDenied
		}
	} else if !fixedKeys(p, "alg", "url", "nonce", "kid") || w.kid == "" || stringField(p, "kid") != w.kid {
		return ErrDenied
	}
	sig, e := fixedB64(signature)
	hash := sha256.Sum256([]byte(protected + "." + payload))
	if e != nil || len(sig) != 64 || !ecdsa.Verify(pub, hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return ErrDenied
	}
	data, e := fixedB64(payload)
	if e != nil {
		return ErrDenied
	}
	switch role {
	case "order", "authorization", "certificate":
		if len(data) != 0 {
			return ErrDenied
		}
	case "account-create":
		m, e := strictObject(data)
		if e != nil {
			return ErrDenied
		}
		if len(m) != 0 && (!fixedKeys(m, "termsOfServiceAgreed") || string(m["termsOfServiceAgreed"]) != "true" || w.terms == "") {
			return ErrDenied
		}
	case "order-create":
		m, e := strictObject(data)
		if e != nil || !fixedKeys(m, "identifiers") {
			return ErrDenied
		}
		var ids []json.RawMessage
		if json.Unmarshal(m["identifiers"], &ids) != nil || len(ids) != len(w.names) {
			return ErrDenied
		}
		for i, raw := range ids {
			x, e := strictObject(raw)
			if e != nil || !fixedKeys(x, "type", "value") || stringField(x, "type") != "dns" || stringField(x, "value") != w.names[i] {
				return ErrDenied
			}
		}
	case "challenge":
		m, e := strictObject(data)
		if e != nil || len(m) != 0 {
			return ErrDenied
		}
	case "finalize":
		m, e := strictObject(data)
		if e != nil || !fixedKeys(m, "csr") {
			return ErrDenied
		}
		csr, e := fixedB64(stringField(m, "csr"))
		if e != nil || validateFixedCSR(csr, w.leaf, w.names) != nil {
			return ErrDenied
		}
	default:
		return ErrDenied
	}
	delete(w.nonces, nonce)
	// Freeze exactly the successfully validated bytes for actual dispatch.
	snapshot := append([]byte(nil), raw...)
	r.Body = io.NopCloser(bytes.NewReader(snapshot))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(snapshot)), nil }
	r.ContentLength = int64(len(snapshot))
	return nil
}
func (w *fixedWire) observe(role string, res *http.Response) error {
	if nonce := res.Header.Get("Replay-Nonce"); nonce != "" {
		if !tokenPattern.MatchString(nonce) || len(w.nonces) >= 64 {
			return ErrDenied
		}
		w.nonces[nonce] = true
	}
	if role == "account-create" && res.StatusCode >= 200 && res.StatusCode < 300 {
		kid := res.Header.Get("Location")
		if kid == "" || w.kid != "" {
			return ErrDenied
		}
		w.kid = kid
	}
	return nil
}

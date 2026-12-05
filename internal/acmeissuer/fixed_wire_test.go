package acmeissuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"testing"
)

func ownedFixedJWS(t *testing.T, k *ecdsa.PrivateKey, url, nonce, kid string, payload []byte, jwk bool) []byte {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	p := map[string]any{"alg": "ES256", "url": url, "nonce": nonce}
	if jwk {
		p["jwk"] = map[string]string{"kty": "EC", "crv": "P-256", "x": b64(k.X.FillBytes(make([]byte, 32))), "y": b64(k.Y.FillBytes(make([]byte, 32)))}
	} else {
		p["kid"] = kid
	}
	raw, _ := json.Marshal(p)
	protected, body := b64(raw), b64(payload)
	hash := sha256.Sum256([]byte(protected + "." + body))
	r, s, e := ecdsa.Sign(rand.Reader, k, hash[:])
	if e != nil {
		t.Fatal(e)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	out, _ := json.Marshal(map[string]string{"protected": protected, "payload": body, "signature": b64(signature)})
	return out
}
func TestFixedWireRejectsSignedWrongPurpose(t *testing.T) {
	account, leaf := key(t), key(t)
	pub, _ := x509.MarshalPKIXPublicKey(account.Public())
	leafDER, _ := x509.MarshalPKIXPublicKey(leaf.Public())
	url, kid := "https://owned.test:1443/acme/order/1", "https://owned.test:1443/acme/account/1"
	for _, mode := range []string{"valid", "nonce", "url", "kid", "jwk-fallback", "wrong-key", "nonempty-poll", "order-identifiers", "challenge-payload", "account-contact", "unknown-role", "signature"} {
		t.Run(mode, func(t *testing.T) {
			wire := &fixedWire{account: pub, leaf: leafDER, names: []string{"owned.test"}, nonces: map[string]bool{"owned-nonce": true}, kid: kid}
			signer, u, n, k, payload, jwk, role := account, url, "owned-nonce", kid, []byte(nil), false, "order"
			switch mode {
			case "nonce":
				n = "unseen"
			case "url":
				u += "-other"
			case "kid":
				k += "-other"
			case "jwk-fallback":
				jwk = true
			case "wrong-key":
				signer = key(t)
			case "nonempty-poll":
				payload = []byte(`{}`)
			case "order-identifiers":
				role = "order-create"
				payload = []byte(`{"identifiers":[{"type":"dns","value":"other.test"}]}`)
			case "challenge-payload":
				role = "challenge"
				payload = []byte(`{"keyAuthorization":"forbidden"}`)
			case "account-contact":
				wire.kid = ""
				role = "account-create"
				jwk = true
				payload = []byte(`{"contact":["mailto:x@example.test"]}`)
			case "unknown-role":
				role = "other"
			}
			raw := ownedFixedJWS(t, signer, u, n, k, payload, jwk)
			if mode == "signature" {
				var env map[string]string
				_ = json.Unmarshal(raw, &env)
				env["signature"] = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
				raw, _ = json.Marshal(env)
			}
			req, _ := http.NewRequest("POST", url, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/jose+json")
			e := wire.validate(req, role)
			if mode == "valid" {
				if e != nil {
					t.Fatal(e)
				}
				if wire.nonces["owned-nonce"] {
					t.Fatal("nonce not consumed")
				}
				if wire.validate(req, role) == nil {
					t.Fatal("nonce replay")
				}
			} else if e == nil {
				t.Fatal("wrong signed wire accepted")
			}
		})
	}
}
func TestFixedCSRRejectsExtraPermissionsAndWrongLeaf(t *testing.T) {
	leaf := key(t)
	der, _ := x509.MarshalPKIXPublicKey(leaf.Public())
	for _, mode := range []string{"valid", "dns", "ip", "email", "subject", "extension", "wrong-key"} {
		t.Run(mode, func(t *testing.T) {
			tmpl := &x509.CertificateRequest{DNSNames: []string{"owned.test"}}
			k := leaf
			switch mode {
			case "dns":
				tmpl.DNSNames = append(tmpl.DNSNames, "other.test")
			case "ip":
				tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			case "email":
				tmpl.EmailAddresses = []string{"x@example.test"}
			case "subject":
				tmpl.Subject = pkix.Name{CommonName: "other"}
			case "extension":
				tmpl.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 19}, Value: []byte{0x30, 0x00}}}
			case "wrong-key":
				k = key(t)
			}
			csr, e := x509.CreateCertificateRequest(rand.Reader, tmpl, k)
			if e != nil {
				t.Fatal(e)
			}
			e = validateFixedCSR(csr, der, []string{"owned.test"})
			if mode == "valid" {
				if e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("wrong CSR accepted")
			}
		})
	}
}

package oidcauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInvalidationCannotResurrectBeginInFlight(t *testing.T) {
	f, c := fixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	f.discoveryHook = func() { close(entered); <-release }
	done := make(chan error, 1)
	go func() { _, e := c.Begin(context.Background(), "A"); done <- e }()
	<-entered
	c.InvalidateSession("A")
	close(release)
	if e := <-done; e == nil {
		t.Fatal("invalidation resurrected pending authentication after metadata returned")
	}
}
func TestExpiredStateNeverExchanges(t *testing.T) {
	f, c := fixture(t)
	cb := authorize(t, f, c, "A")
	c.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if _, e := c.Complete(context.Background(), "A", cb); e == nil {
		t.Fatal("expired state accepted")
	}
	if f.requests != 0 {
		t.Fatal("expired state exchanged token")
	}
}
func TestCallbackIssuerErrorAndOneTimeFailure(t *testing.T) {
	for _, kind := range []string{"issuer", "error", "empty-code"} {
		t.Run(kind, func(t *testing.T) {
			f, c := fixture(t)
			cb := authorize(t, f, c, "A")
			original := cb
			switch kind {
			case "issuer":
				cb.Issuer = "https://foreign.invalid"
			case "error":
				cb.Error = "access_denied"
			case "empty-code":
				cb.Code = ""
			}
			if _, e := c.Complete(context.Background(), "A", cb); e == nil {
				t.Fatal("bad callback accepted")
			}
			if f.requests != 0 {
				t.Fatal("bad callback exchanged token")
			}
			if _, e := c.Complete(context.Background(), "A", original); e == nil {
				t.Fatal("failed state reusable")
			}
		})
	}
}
func TestContextCancellationBoundsTokenExchange(t *testing.T) {
	f, c := fixture(t)
	cb := authorize(t, f, c, "A")
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	f.tokenHook = func() { close(entered); <-release }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, e := c.Complete(ctx, "A", cb); done <- e }()
	<-entered
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("canceled exchange accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not bound exchange")
	}
}

type secretSource struct {
	value []byte
	calls atomic.Int32
}

func (s *secretSource) ResolveOIDCSecret(_ context.Context, provider string) ([]byte, error) {
	s.calls.Add(1)
	if provider != "synthetic" {
		return nil, fmt.Errorf("wrong provider")
	}
	return s.value, nil
}
func clientWithConfig(t *testing.T, f *issuerFixture, cfg Config, secrets CredentialResolver) *Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	base := f.server.URL
	c, e := New(cfg, NetworkPolicy{RootCAs: roots, Endpoints: map[string][]netip.Addr{base + "/.well-known/openid-configuration": {netip.MustParseAddr("127.0.0.1")}, base + "/token": {netip.MustParseAddr("127.0.0.1")}, base + "/keys": {netip.MustParseAddr("127.0.0.1")}}}, secrets)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return c
}
func TestConfidentialClientResolvesSecretPrivately(t *testing.T) {
	f, public := fixture(t)
	cfg := public.cfg
	cfg.ClientAuth = "client_secret_basic"
	f.secret = "synthetic-secret"
	resolver := &secretSource{value: []byte(f.secret)}
	c := clientWithConfig(t, f, cfg, resolver)
	cb := authorize(t, f, c, "A")
	v, e := c.Complete(context.Background(), "A", cb)
	if e != nil || !v.Verified() {
		t.Fatal("confidential authentication failed", e)
	}
	if resolver.calls.Load() != 1 || strings.Trim(string(resolver.value), "\x00") != "" {
		t.Fatal("secret not resolved once and cleared")
	}
	for _, v := range []any{c, v, cfg} {
		raw, _ := json.Marshal(v)
		if strings.Contains(string(raw), f.secret) || strings.Contains(fmt.Sprintf("%+v", v), f.secret) {
			t.Fatal("secret leaked")
		}
	}
}
func TestNetworkPinsTLSAndRedirectBoundaries(t *testing.T) {
	f, existing := fixture(t)
	cfg := existing.cfg
	base := f.server.URL
	ip := netip.MustParseAddr("127.0.0.1")
	endpoints := map[string][]netip.Addr{base + "/.well-known/openid-configuration": {ip}, base + "/token": {ip}, base + "/keys": {ip}}
	if _, e := New(cfg, NetworkPolicy{}, nil); e == nil {
		t.Fatal("missing pins accepted")
	}
	for _, field := range []string{"issuer", "token", "redirect"} {
		bad := cfg
		switch field {
		case "issuer":
			bad.Issuer = "http://127.0.0.1"
		case "token":
			bad.TokenEndpoint = "http://169.254.169.254/token"
		case "redirect":
			bad.RedirectURI = "http://remote.invalid/callback"
		}
		if _, e := New(bad, NetworkPolicy{Endpoints: endpoints}, nil); e == nil {
			t.Fatal("unsafe endpoint accepted", field)
		}
	}
	c, e := New(cfg, NetworkPolicy{Endpoints: endpoints}, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if _, e := c.Begin(context.Background(), "A"); e == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
	// Even on an authorized host the transport never follows redirect to a new
	// location. This endpoint response is a real TLS redirect.
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://169.254.169.254/latest", 302)
	})
	f.discoveryHandler = redirect
	if _, e := existing.Begin(context.Background(), "A"); e == nil {
		t.Fatal("discovery redirect accepted")
	}
}
func TestSigningAlgorithmsRealCrypto(t *testing.T) {
	message := []byte("real-signed-token.payload")
	hash := sha256.Sum256(message)
	t.Run("RS256", func(t *testing.T) {
		key, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			t.Fatal(e)
		}
		sig, e := rsa.SignPKCS1v15(rand.Reader, key, 0, hash[:])
		_ = sig
		_ = e
		// Hash identifier must be SHA256; zero is deliberately not a valid RS256 signature.
		k := jwk{Kty: "RSA", Kid: "k", Alg: "RS256", N: enc(key.N.Bytes()), E: enc(big.NewInt(int64(key.E)).Bytes())}
		if k.verify("RS256", message, sig) {
			t.Fatal("raw-hash RSA signature accepted")
		}
		sig, e = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if e != nil {
			t.Fatal(e)
		}
		if !k.verify("RS256", message, sig) {
			t.Fatal("valid RS256 failed")
		}
		sig[0] ^= 1
		if k.verify("RS256", message, sig) {
			t.Fatal("modified RS256 accepted")
		}
	})
	t.Run("ES256", func(t *testing.T) {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		r, s, e := ecdsa.Sign(rand.Reader, key, hash[:])
		if e != nil {
			t.Fatal(e)
		}
		sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		k := jwk{Kty: "EC", Kid: "k", Alg: "ES256", Crv: "P-256", X: enc(key.X.FillBytes(make([]byte, 32))), Y: enc(key.Y.FillBytes(make([]byte, 32)))}
		if !k.verify("ES256", message, sig) {
			t.Fatal("valid ES256 failed")
		}
		sig[0] ^= 1
		if k.verify("ES256", message, sig) {
			t.Fatal("modified ES256 accepted")
		}
	})
	t.Run("EdDSA", func(t *testing.T) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		k := jwk{Kty: "OKP", Kid: "k", Alg: "EdDSA", Crv: "Ed25519", X: enc(pub)}
		sig := ed25519.Sign(key, message)
		if !k.verify("EdDSA", message, sig) {
			t.Fatal("valid EdDSA failed")
		}
		for _, change := range []func(*jwk){func(k *jwk) { k.Alg = "RS256" }, func(k *jwk) { k.Use = "enc" }, func(k *jwk) { k.Ops = []string{"sign"} }, func(k *jwk) { k.Crv = "X25519" }} {
			bad := k
			change(&bad)
			if bad.verify("EdDSA", message, sig) {
				t.Fatal("invalid key purpose accepted")
			}
		}
	})
}
func TestStrictJSONRejectsAmbiguousDocuments(t *testing.T) {
	for _, raw := range []string{`{"iss":"one","iss":"two"}`, `{"nested":{"kid":"a","kid":"b"}}`, `{"keys":[{"kid":"a","kid":"b"}]}`, `{} {}`, `[1,]`} {
		var out any
		if strictDecode([]byte(raw), &out) == nil {
			t.Fatal("ambiguous document accepted", raw)
		}
	}
	var out any
	if strictDecode([]byte(`{"known":1,"extension":{"value":true}}`), &out) != nil {
		t.Fatal("valid extension rejected")
	}
}

func TestProtocolClaimNamesAreCaseSensitive(t *testing.T) {
	f, c := fixture(t)
	f.mutate = func(claims map[string]any) { claims["ISS"] = claims["iss"]; delete(claims, "iss") }
	cb := authorize(t, f, c, "A")
	if _, e := c.Complete(context.Background(), "A", cb); e == nil {
		t.Fatal("noncanonical ISS alias accepted as required iss")
	}
}
func TestProtocolNestedFieldNamesRejectCaseAliases(t *testing.T) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if strictDecode([]byte(`{"keys":[{"kty":"OKP","KID":"one","crv":"Ed25519","x":"eA"}]}`), &set) == nil {
		t.Fatal("nested KID alias accepted")
	}
}

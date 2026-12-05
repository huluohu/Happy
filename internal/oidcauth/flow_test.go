package oidcauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// This issuer owns its loopback TLS key and synthetic identities. Requests traverse
// actual TLS/HTTP, redirects, PKCE code exchange and cryptographic verification.
type issuerFixture struct {
	t                *testing.T
	server           *httptest.Server
	key              ed25519.PrivateKey
	mu               sync.Mutex
	codes            map[string]url.Values
	mutate           func(map[string]any)
	kid              string
	published        string
	tokenHook        func()
	requests         int
	secret           string
	discoveryMutate  func(map[string]any)
	discoveryHook    func()
	discoveryHandler http.Handler
}

func fixture(t *testing.T) (*issuerFixture, *Client) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &issuerFixture{t: t, key: key, codes: map[string]url.Values{}, kid: "one", published: "one"}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	base := f.server.URL
	c, e := New(Config{ProviderID: "synthetic", Issuer: base, ClientID: "client", RedirectURI: "http://127.0.0.1:43127/callback", AuthorizationEndpoint: base + "/authorize", TokenEndpoint: base + "/token", JWKSURI: base + "/keys", Algorithms: []string{"EdDSA"}}, NetworkPolicy{Endpoints: map[string][]netip.Addr{base + "/.well-known/openid-configuration": {netip.MustParseAddr("127.0.0.1")}, base + "/token": {netip.MustParseAddr("127.0.0.1")}, base + "/keys": {netip.MustParseAddr("127.0.0.1")}}, RootCAs: roots}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return f, c
}
func (f *issuerFixture) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		if f.discoveryHandler != nil {
			f.discoveryHandler.ServeHTTP(w, r)
			return
		}
		if f.discoveryHook != nil {
			f.discoveryHook()
		}
		d := map[string]any{"issuer": f.server.URL, "authorization_endpoint": f.server.URL + "/authorize", "token_endpoint": f.server.URL + "/token", "jwks_uri": f.server.URL + "/keys", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"EdDSA"}, "token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic"}, "code_challenge_methods_supported": []string{"S256"}}
		if f.discoveryMutate != nil {
			f.discoveryMutate(d)
		}
		json.NewEncoder(w).Encode(d)
	case "/authorize":
		q := r.URL.Query()
		if q.Get("response_type") != "code" || q.Get("scope") != "openid" || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("client_id") != "client" {
			f.t.Error("invalid authorize request")
			http.Error(w, "bad", 400)
			return
		}
		f.mu.Lock()
		code := fmt.Sprintf("code-%d", len(f.codes)+1)
		f.codes[code] = q
		f.mu.Unlock()
		target, _ := url.Parse(q.Get("redirect_uri"))
		target.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {f.server.URL}}.Encode()
		http.Redirect(w, r, target.String(), 302)
	case "/token":
		f.mu.Lock()
		f.requests++
		hook := f.tokenHook
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
		if e := r.ParseForm(); e != nil {
			http.Error(w, "bad", 400)
			return
		}
		f.mu.Lock()
		q, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		f.mu.Unlock()
		h := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || r.Method != "POST" || r.Form.Get("grant_type") != "authorization_code" || q.Get("code_challenge") != enc(h[:]) || q.Get("redirect_uri") != r.Form.Get("redirect_uri") {
			http.Error(w, "bad", 400)
			return
		}
		if f.secret != "" {
			user, pass, ok := r.BasicAuth()
			if !ok || user != "client" || pass != f.secret {
				http.Error(w, "bad secret", 401)
				return
			}
		} else if r.Form.Get("client_id") != "client" {
			http.Error(w, "bad client", 400)
			return
		}
		claims := map[string]any{"iss": f.server.URL, "sub": "synthetic-subject", "aud": "client", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": q.Get("nonce"), "email": "untrusted-profile@example.invalid", "email_verified": true}
		if f.mutate != nil {
			f.mutate(claims)
		}
		header, _ := json.Marshal(map[string]any{"alg": "EdDSA", "kid": f.kid, "typ": "JWT"})
		body, _ := json.Marshal(claims)
		signed := enc(header) + "." + enc(body)
		sig := ed25519.Sign(f.key, []byte(signed))
		json.NewEncoder(w).Encode(map[string]any{"id_token": signed + "." + enc(sig), "access_token": "discard-me", "token_type": "Bearer", "expires_in": 60})
	case "/keys":
		pub := f.key.Public().(ed25519.PublicKey)
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": f.published, "alg": "EdDSA", "use": "sig", "x": enc(pub)}}})
	default:
		http.NotFound(w, r)
	}
}
func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func authorize(t *testing.T, f *issuerFixture, c *Client, session string) Callback {
	t.Helper()
	a, e := c.Begin(context.Background(), session)
	if e != nil {
		t.Fatal(e)
	}
	browser := f.server.Client()
	browser.CheckRedirect = func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
	res, e := browser.Get(a.URL)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	if res.StatusCode != 302 {
		t.Fatalf("status %d", res.StatusCode)
	}
	u, e := url.Parse(res.Header.Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	q := u.Query()
	return Callback{State: q.Get("state"), Code: q.Get("code"), Issuer: q.Get("iss")}
}
func TestAuthorizationCodePKCERedirect(t *testing.T) {
	f, c := fixture(t)
	cb := authorize(t, f, c, "browser-A")
	got, e := c.Complete(context.Background(), "browser-A", cb)
	if e != nil {
		t.Fatal(e)
	}
	if got.Issuer() != f.server.URL || got.Subject() != "synthetic-subject" || got.Claims().Email != "untrusted-profile@example.invalid" {
		t.Fatalf("bad verified identity: %v", got)
	}
	if _, e = c.Complete(context.Background(), "browser-A", cb); e == nil {
		t.Fatal("replay accepted")
	}
}
func TestSessionIsolationAndCancellation(t *testing.T) {
	f, c := fixture(t)
	cb := authorize(t, f, c, "A")
	if _, e := c.Complete(context.Background(), "B", cb); e == nil {
		t.Fatal("foreign session accepted")
	}
	if _, e := c.Complete(context.Background(), "A", cb); e != nil {
		t.Fatal("foreign attempt consumed owner state", e)
	}
	cb = authorize(t, f, c, "A")
	c.Cancel("A", cb.State)
	if _, e := c.Complete(context.Background(), "A", cb); e == nil {
		t.Fatal("cancelled state accepted")
	}
}
func TestStrictClaims(t *testing.T) {
	cases := map[string]func(map[string]any){"issuer": func(c map[string]any) { c["iss"] = "https://other.invalid" }, "audience": func(c map[string]any) { c["aud"] = "foreign" }, "nonce": func(c map[string]any) { c["nonce"] = "foreign" }, "expired": func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, "future-iat": func(c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() }, "missing-iat": func(c map[string]any) { delete(c, "iat") }, "azp": func(c map[string]any) { c["aud"] = []string{"client", "other"}; c["azp"] = "other" }, "missing-azp": func(c map[string]any) { c["aud"] = []string{"client", "other"} }, "empty-sub": func(c map[string]any) { c["sub"] = "" }}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, c := fixture(t)
			f.mutate = mutate
			cb := authorize(t, f, c, "A")
			if _, e := c.Complete(context.Background(), "A", cb); e == nil {
				t.Fatal("invalid claims accepted")
			}
		})
	}
}
func TestDiscoveryMismatchNeverExchanges(t *testing.T) {
	f, c := fixture(t)
	f.discoveryMutate = func(d map[string]any) { d["token_endpoint"] = "https://attacker.invalid/token" }
	if _, e := c.Begin(context.Background(), "A"); e == nil {
		t.Fatal("unapproved discovery endpoint accepted")
	}
	if f.requests != 0 {
		t.Fatal("token exchange occurred")
	}
}
func TestUnknownKeyFailsClosedAndRotates(t *testing.T) {
	f, c := fixture(t)
	cb := authorize(t, f, c, "A")
	if _, e := c.Complete(context.Background(), "A", cb); e != nil {
		t.Fatal(e)
	}
	f.kid = "two"
	f.published = "two"
	cb = authorize(t, f, c, "A")
	if _, e := c.Complete(context.Background(), "A", cb); e != nil {
		t.Fatal("valid key rotation refused", e)
	}
	f.kid = "unknown"
	cb = authorize(t, f, c, "A")
	if _, e := c.Complete(context.Background(), "A", cb); e == nil {
		t.Fatal("unknown kid accepted")
	}
}
func TestLateCancellationAndConcurrentReplay(t *testing.T) {
	f, c := fixture(t)
	cb := authorize(t, f, c, "A")
	entered, release := make(chan struct{}), make(chan struct{})
	f.tokenHook = func() { close(entered); <-release }
	done := make(chan error, 1)
	go func() { _, e := c.Complete(context.Background(), "A", cb); done <- e }()
	<-entered
	if _, e := c.Complete(context.Background(), "A", cb); e == nil {
		t.Fatal("concurrent replay accepted")
	}
	c.InvalidateSession("A")
	close(release)
	if e := <-done; e == nil {
		t.Fatal("late result survived invalidation")
	}
}
func TestSecretsNotInPublicConfig(t *testing.T) {
	_, c := fixture(t)
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), "client") {
		t.Fatal("client serialized private state")
	}
}

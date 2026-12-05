package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/oidcauth"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type httpOIDCIssuer struct {
	server    *httptest.Server
	key       ed25519.PrivateKey
	mu        sync.Mutex
	nonce     map[string]string
	tokenHook func()
	subject   string
}

func httpOIDCFixture(t *testing.T) (*httpOIDCIssuer, *x509.CertPool, core.OIDCProviderDraft) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &httpOIDCIssuer{key: key, nonce: map[string]string{}, subject: "approved-external-subject"}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := f.server.URL
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"EdDSA"}, "token_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"}})
		case "/authorize":
			q := r.URL.Query()
			code := core.NewID()
			f.mu.Lock()
			f.nonce[code] = q.Get("nonce") + "|" + q.Get("code_challenge")
			f.mu.Unlock()
			u, _ := url.Parse(q.Get("redirect_uri"))
			u.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {base}}.Encode()
			http.Redirect(w, r, u.String(), 302)
		case "/token":
			f.mu.Lock()
			hook := f.tokenHook
			f.mu.Unlock()
			if hook != nil {
				hook()
			}
			r.ParseForm()
			f.mu.Lock()
			stored, ok := f.nonce[r.Form.Get("code")]
			delete(f.nonce, r.Form.Get("code"))
			sub := f.subject
			f.mu.Unlock()
			pair := strings.Split(stored, "|")
			h := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if !ok || len(pair) != 2 || pair[1] != base64.RawURLEncoding.EncodeToString(h[:]) {
				http.Error(w, "bad", 400)
				return
			}
			header, _ := json.Marshal(map[string]any{"alg": "EdDSA", "kid": "owned"})
			body, _ := json.Marshal(map[string]any{"iss": base, "sub": sub, "aud": "happy", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": pair[0], "email": "owner@example.invalid", "email_verified": true, "role": "owner"})
			enc := base64.RawURLEncoding.EncodeToString
			data := enc(header) + "." + enc(body)
			json.NewEncoder(w).Encode(map[string]any{"id_token": data + "." + enc(ed25519.Sign(f.key, []byte(data))), "token_type": "Bearer", "access_token": "discard"})
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "OKP", "kid": "owned", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey)), "alg": "EdDSA"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	base := f.server.URL
	ip := netip.MustParseAddr("127.0.0.1")
	return f, roots, core.OIDCProviderDraft{Config: oidcauth.Config{ProviderID: "owned", Issuer: base, ClientID: "happy", RedirectURI: "http://127.0.0.1:44321/oidc/callback", AuthorizationEndpoint: base + "/authorize", TokenEndpoint: base + "/token", JWKSURI: base + "/keys", Algorithms: []string{"EdDSA"}, RequireResponseIssuer: true}, Pins: map[string][]netip.Addr{base + "/.well-known/openid-configuration": {ip}, base + "/token": {ip}, base + "/keys": {ip}}, Enabled: true}
}

// This is a real owned HTTP/TLS journey with synthetic seeded identity. It is
// not first-time enrollment, browser SameSite qualification, or external login.
func TestOIDCHTTPApprovedMappingCallbackAndRevocationJourney(t *testing.T) {
	issuer, roots, draft := httpOIDCFixture(t)
	s := enrolledFixtureOptions(t, core.OpenOptions{OIDCTrustRoots: roots}, identity.Account{Username: "oidc-viewer", DisplayName: "OIDC Viewer", Role: "viewer"})
	server := httptest.NewUnstartedServer(s)
	s.host = server.Listener.Addr().String()
	s.origin = "http://" + s.host // Keep the test-selected listener authority and origin paired.
	server.Start()
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 5 * time.Second
	call := func(method, path string, body any, cookie *http.Cookie) (int, []byte, []*http.Cookie) {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req, e := http.NewRequest(method, server.URL+path, strings.NewReader(string(raw)))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", server.URL)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		data, e := io.ReadAll(res.Body)
		if e != nil {
			t.Fatal(e)
		}
		return res.StatusCode, data, res.Cookies()
	}
	must := func(want int, method, path string, body any, cookie *http.Cookie) ([]byte, []*http.Cookie) {
		t.Helper()
		status, data, cookies := call(method, path, body, cookie)
		if status != want {
			t.Fatalf("%s %s: %d %s", method, path, status, data)
		}
		return data, cookies
	}
	_, cookies := must(200, "GET", "/api/auth/mode", nil, nil)
	ownerIntent := cookies[0]
	_, cookies = must(200, "POST", "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}, ownerIntent)
	owner := cookies[0]
	data, _ := must(200, "GET", "/api/account/list", nil, owner)
	var accounts core.AccountsState
	if e := json.Unmarshal(data, &accounts); e != nil {
		t.Fatal(e)
	}
	viewer := ""
	for _, a := range accounts.Accounts {
		if a.Username == "oidc-viewer" {
			viewer = a.ID
		}
	}
	if viewer == "" {
		t.Fatal("viewer missing")
	}
	draft.Config.RedirectURI = server.URL + "/api/oidc/callback"
	approve := func(path string, body any) {
		t.Helper()
		data, _ := must(200, "POST", path, body, owner)
		var plan core.OIDCPlan
		if json.Unmarshal(data, &plan) != nil || plan.ID == "" {
			t.Fatal("no plan")
		}
		must(200, "POST", "/api/oidc/execute", map[string]any{"planId": plan.ID, "key": "http-" + core.NewID(), "confirm": true}, owner)
	}
	approve("/api/oidc/provider-preview", map[string]any{"config": draft.Config, "pins": draft.Pins, "enabled": true, "currentPassword": "synthetic enrolled server fixture"})
	approve("/api/oidc/mapping-preview", map[string]any{"providerId": "owned", "subject": "approved-external-subject", "accountId": viewer, "revoke": false, "currentPassword": "synthetic enrolled server fixture"})
	_, cookies = must(200, "GET", "/api/auth/mode", nil, nil)
	intent := cookies[0]
	data, _ = must(200, "POST", "/api/oidc/begin", map[string]string{"providerId": "owned"}, intent)
	var auth oidcauth.Authorization
	if json.Unmarshal(data, &auth) != nil || auth.State == "" {
		t.Fatal("begin")
	}
	browser := issuer.server.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, e := browser.Get(auth.URL)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	callback, e := url.Parse(res.Header.Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	_, pageCookies := must(200, "GET", callback.RequestURI(), nil, nil)
	if len(pageCookies) != 0 {
		t.Fatal("cross-site callback issued cookie")
	}
	body := map[string]string{"state": callback.Query().Get("state"), "code": callback.Query().Get("code"), "issuer": callback.Query().Get("iss"), "error": ""}
	must(401, "POST", "/api/oidc/complete", body, ownerIntent)
	_, cookies = must(200, "POST", "/api/oidc/complete", body, intent)
	if len(cookies) != 1 || cookies[0].SameSite != http.SameSiteStrictMode || !cookies[0].HttpOnly {
		t.Fatal("unsafe session")
	}
	logged := cookies[0]
	must(401, "POST", "/api/oidc/complete", body, intent)
	data, _ = must(200, "GET", "/api/account/me", nil, logged)
	if !strings.Contains(string(data), `"role":"viewer"`) {
		t.Fatal("provider role escalated", string(data))
	}
	must(403, "GET", "/api/oidc/configuration", nil, logged)
	approve("/api/oidc/mapping-preview", map[string]any{"providerId": "owned", "subject": "approved-external-subject", "accountId": viewer, "revoke": true, "currentPassword": "synthetic enrolled server fixture"})
	must(401, "GET", "/api/account/me", nil, logged)
}

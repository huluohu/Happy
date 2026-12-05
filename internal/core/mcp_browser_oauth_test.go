package core

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/mcpcatalog"
)

func TestExternalMCPBrowserOAuthCommitsOnlyReviewedProfile(t *testing.T) {
	const callback = "https://happy.example.test:16666" + mcpcatalog.BrowserOAuthCallbackPath
	var issuer string
	var calls atomic.Int32
	provider := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
				"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
				"token_endpoint_auth_methods_supported": []string{"none"}, "authorization_response_iss_parameter_supported": true})
		case "/token":
			calls.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"access_token": "provider-synthetic-access-token", "token_type": "Bearer", "expires_in": 120, "scope": "tools:read"})
		default:
			t.Error("unexpected call to protected resource", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	issuer = "https://" + provider.Listener.Addr().String()
	provider.StartTLS()
	defer provider.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "oauth.json")
	pending := map[string]any{"version": 1, "state": "oauth_pending", "protocol": "2025-11-25",
		"endpoint": issuer + "/mcp", "rootPEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})),
		"issuer": issuer, "publicClientId": "fixture-client", "scope": "tools:read", "browserCallback": callback,
		"revocationEndpoint": issuer + "/revoke"}
	write := func() {
		b, _ := json.Marshal(pending)
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write()
	p, e := OpenExternalMCPProfile(path, "16666", "version_info")
	if e != nil {
		t.Fatal(e)
	}
	initial, digest, e := p.Review()
	if e != nil || initial.State != "oauth_pending" || initial.Scope != "tools:read" || initial.Issuer != issuer || calls.Load() != 0 {
		t.Fatal("pending profile requires a local-only review", e)
	}
	if _, _, e = p.BeginBrowserOAuth(t.Context(), digest, "https://other.example.test:16666"+mcpcatalog.BrowserOAuthCallbackPath); e == nil {
		t.Fatal("unregistered redirect accepted")
	}
	stage := func() *ExternalMCPBrowserOAuth {
		a, link, e := p.BeginBrowserOAuth(t.Context(), digest, callback)
		if e != nil {
			t.Fatal(e)
		}
		u, _ := url.Parse(link)
		q := url.Values{"code": {"owned-code"}, "iss": {issuer}, "state": {u.Query().Get("state")}}
		if e = a.StageCallback(q.Encode()); e != nil {
			t.Fatal(e)
		}
		return a
	}
	changed := stage()
	pending["scope"] = "tools:different"
	write()
	if e = changed.Finish(t.Context(), func() bool { return true }); e == nil || calls.Load() != 0 {
		t.Fatal("profile change must prevent exchange", e)
	}
	pending["scope"] = "tools:read"
	write()
	active := stage()
	if e = active.Finish(t.Context(), func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	v, _, e := p.Review()
	if e != nil || v.State != "connected" || v.Tool != "version_info" || calls.Load() != 1 {
		t.Fatal("exactly one valid token should be stored", e)
	}
}

//go:build linux

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/mcpcatalog"
)

func TestMCPBrowserOAuthSeparatesCallbackFromOwnerCompletion(t *testing.T) {
	s, owner, other := deviceHTTPSFixture(t, false)
	var issuer string
	var token, metadata atomic.Int32
	provider := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			metadata.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"}, "authorization_response_iss_parameter_supported": true})
		case "/token":
			token.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"access_token": "private-browser-fixture-token", "token_type": "Bearer", "expires_in": 120, "scope": "tools:read"})
		default:
			t.Error("unexpected peer contact", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	issuer = "https://" + provider.Listener.Addr().String()
	provider.StartTLS()
	defer provider.Close()
	d := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(d, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(d, "profile.json")
	body, _ := json.Marshal(map[string]any{"version": 1, "state": "oauth_pending", "protocol": "2025-11-25", "endpoint": issuer + "/mcp", "rootPEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})), "issuer": issuer, "publicClientId": "fixture-client", "scope": "tools:read", "browserCallback": owner.origin + mcpcatalog.BrowserOAuthCallbackPath})
	if e := os.WriteFile(path, body, 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureExternalMCP(path, "version_info"); e != nil {
		t.Fatal(e)
	}
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	deviceReviewPasswordLogin(t, other, "fixture-owner")
	base := mcpExternalPath + "/oauth"
	confirmed := func(id string) any { return map[string]any{"id": id, "confirm": true} }
	r := owner.call(t, base+"/preview", map[string]any{})
	var result struct{ ID, Link, State string }
	if r.status != 200 || json.Unmarshal(r.body, &result) != nil || result.ID == "" || metadata.Load() != 0 {
		t.Fatalf("invalid preview: %#v", r)
	}
	id := result.ID
	if r = other.call(t, base+"/start", confirmed(id)); r.status != 409 {
		t.Fatal("another session may not start", r.status)
	}
	if r = owner.call(t, base+"/start", confirmed(id)); r.status != 200 || json.Unmarshal(r.body, &result) != nil || result.Link == "" || metadata.Load() != 1 {
		t.Fatal("owner start did not yield link", r.status, string(r.body))
	}
	u, e := url.Parse(result.Link)
	if e != nil {
		t.Fatal(e)
	}
	q := url.Values{"state": {u.Query().Get("state")}, "iss": {issuer}, "code": {"owned-callback-code"}}
	full := owner.origin + mcpcatalog.BrowserOAuthCallbackPath + "?" + q.Encode()
	cookieFree := &http.Client{Transport: owner.client.Transport}
	callback, e := cookieFree.Get(full)
	if e != nil {
		t.Fatal(e)
	}
	callback.Body.Close()
	if callback.StatusCode != 200 || callback.Header.Get("Referrer-Policy") != "no-referrer" || token.Load() != 0 {
		t.Fatal("callback must not exchange or require a session", callback.StatusCode, token.Load())
	}
	if r = other.call(t, base+"/finish", confirmed(id)); r.status != 409 || token.Load() != 0 {
		t.Fatal("foreign session finished consent")
	}
	if r = owner.call(t, base+"/finish", confirmed(id)); r.status != 200 || token.Load() != 1 || strings.Contains(string(r.body), "private-browser-fixture-token") {
		t.Fatal("owner must finish once without token projection", r.status, string(r.body))
	}
	if r = owner.call(t, base+"/finish", confirmed(id)); r.status != 409 || token.Load() != 1 {
		t.Fatal("replay accepted")
	}
	if r = owner.call(t, mcpExternalPath, nil); r.status != 200 || !strings.Contains(string(r.body), `"state":"connected"`) {
		t.Fatal("connection not published", r.status, string(r.body))
	}
}

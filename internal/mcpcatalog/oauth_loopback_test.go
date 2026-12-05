package mcpcatalog

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestNativeOAuthCodeBindsIssuerVerifierAndExactResource(t *testing.T) {
	for _, mode := range []string{"valid", "issuer_missing", "issuer_mismatch", "unadvertised_issuer_mismatch", "unadvertised_issuer_absent", "issuer_duplicate", "metadata_mismatch", "scope_changed", "state_wrong_then_valid"} {
		t.Run(mode, func(t *testing.T) {
			var issuer string
			var mu sync.Mutex
			var firstChallenge, uriSeen string
			var tokens int
			clientID, scope := "owned-reader", "tools:read"
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/.well-known/oauth-authorization-server":
					if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
						t.Error("metadata request not constrained")
					}
					advertised := issuer
					if mode == "metadata_mismatch" {
						advertised += "/relabelled"
					}
					json.NewEncoder(w).Encode(map[string]any{
						"issuer": advertised, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
						"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
						"token_endpoint_auth_methods_supported":          []string{"none"},
						"authorization_response_iss_parameter_supported": mode != "unadvertised_issuer_mismatch" && mode != "unadvertised_issuer_absent",
					})
				case "/authorize":
					query := r.URL.Query()
					if r.Method != "GET" || query.Get("response_type") != "code" || query.Get("client_id") != clientID ||
						query.Get("scope") != scope || query.Get("code_challenge_method") != "S256" ||
						query.Get("resource") != issuer+"/mcp" || len(query.Get("state")) < 40 || len(query.Get("code_challenge")) != 43 {
						t.Error("authorization did not bind exact scope or PKCE")
					}
					firstChallenge, uriSeen = query.Get("code_challenge"), query.Get("redirect_uri")
					got, err := url.Parse(uriSeen)
					if err != nil || got.Scheme != "http" || got.Hostname() != "127.0.0.1" ||
						got.Port() == "" || got.Path != "/oauth/callback" {
						t.Error("invalid native callback")
					}
					callback := url.Values{"state": {query.Get("state")}, "code": {"one-owned-authorization-code"}}
					switch mode {
					case "issuer_missing", "unadvertised_issuer_absent":
					case "issuer_duplicate":
						callback.Add("iss", issuer)
						callback.Add("iss", issuer)
					case "issuer_mismatch", "unadvertised_issuer_mismatch":
						callback.Set("iss", issuer+"/")
					default:
						callback.Set("iss", issuer)
					}
					http.Redirect(w, r, uriSeen+"?"+callback.Encode(), http.StatusFound)
				case "/token":
					tokens++
					if r.Method != "POST" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.ParseForm() != nil ||
						r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != clientID ||
						r.PostForm.Get("redirect_uri") != uriSeen || r.PostForm.Get("resource") != issuer+"/mcp" ||
						r.PostForm.Get("code") != "one-owned-authorization-code" || len(r.PostForm) != 6 {
						t.Error("token exchange is not bound to original authorization")
					}
					verifier := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
					if base64.RawURLEncoding.EncodeToString(verifier[:]) != firstChallenge {
						t.Error("PKCE verifier is unrelated to approved attempt")
					}
					if mode == "scope_changed" {
						scope = "tools:write"
					}
					json.NewEncoder(w).Encode(map[string]any{"access_token": "owned-issued-access-token", "token_type": "Bearer", "expires_in": 120, "scope": scope, "refresh_token": "ignored-fixture-refresh-token"})
				default:
					t.Error("unexpected request", r.URL.Path)
					w.WriteHeader(404)
				}
			})
			s := httptest.NewUnstartedServer(handler)
			issuer = "https://" + s.Listener.Addr().String()
			s.StartTLS()
			defer s.Close()
			p, err := NewNativeOAuthProfile(issuer+"/mcp", s.Certificate(), false, issuer, clientID, scope)
			if err != nil {
				t.Fatal(err)
			}
			out, err := p.Authorize(t.Context(), func(link string) error {
				if mode == "metadata_mismatch" {
					t.Error("invalid identity metadata reached presentation")
				}
				if mode == "state_wrong_then_valid" {
					u, _ := url.Parse(link)
					r, e := http.Get(u.Query().Get("redirect_uri") + "?state=not_this_flow&code=unexpected")
					if e != nil {
						return e
					}
					r.Body.Close()
					if r.StatusCode != 403 {
						t.Error("wrong state did not fail closed")
					}
				}
				r, e := s.Client().Get(link)
				if e != nil {
					return e
				}
				r.Body.Close()
				if r.Header.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(r.Header.Get("Cache-Control"), "no-store") {
					t.Error("callback may leak its URL or credentials")
				}
				return nil
			}, func() error { return nil })
			mu.Lock()
			defer mu.Unlock()
			if mode == "valid" || mode == "state_wrong_then_valid" || mode == "unadvertised_issuer_absent" {
				if err != nil || out.Bearer() != "owned-issued-access-token" || tokens != 1 {
					t.Fatal("valid owner callback did not exchange once", err, tokens)
				}
			} else if mode == "scope_changed" {
				if err == nil || tokens != 1 {
					t.Fatal("different scope published an access token", tokens)
				}
			} else if err == nil || tokens != 0 {
				t.Fatal("issuer mismatch/absence was not fenced before exchange", err, tokens)
			}
		})
	}
}

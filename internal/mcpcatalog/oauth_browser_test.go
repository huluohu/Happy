package mcpcatalog

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrowserOAuthStagesConsentAndExchangesOnce(t *testing.T) {
	const redirect = "https://happy.test:16666/api/mcp/external/oauth/callback"
	var issuer, challenge string
	var exchanges atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
				"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
				"token_endpoint_auth_methods_supported": []string{"none"}, "authorization_response_iss_parameter_supported": true,
			})
		case "/token":
			exchanges.Add(1)
			if r.Method != http.MethodPost || r.ParseForm() != nil {
				t.Error("unexpected token request")
				w.WriteHeader(400)
				return
			}
			verifier := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if r.PostForm.Get("resource") != issuer+"/mcp" || r.PostForm.Get("redirect_uri") != redirect ||
				r.PostForm.Get("code") != "only-browser-code" || base64.RawURLEncoding.EncodeToString(verifier[:]) != challenge {
				t.Error("token request must use exact audience, redirect and verifier")
				w.WriteHeader(400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "issued-just-once", "token_type": "Bearer", "expires_in": 120, "scope": "tools:read"})
		default:
			t.Errorf("unintended network request: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	issuer = "https://" + s.Listener.Addr().String()
	s.StartTLS()
	defer s.Close()
	p, e := NewNativeOAuthProfile(issuer+"/mcp", s.Certificate(), false, issuer, "fixture-client", "tools:read")
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"http://happy.test/api/mcp/external/oauth/callback", redirect + "?next=other", redirect + "#x", "https://happy.test:16666/api/mcp/external/oauth/callback/"} {
		if _, _, e = p.BeginBrowser(t.Context(), bad); e == nil {
			t.Fatalf("accepted nonregistered redirect format %q", bad)
		}
	}
	attempt, link, e := p.BeginBrowser(t.Context(), redirect)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(link)
	if e != nil {
		t.Fatal(e)
	}
	q := u.Query()
	challenge = q.Get("code_challenge")
	if u.Scheme != "https" || u.Host != s.Listener.Addr().String() || u.Path != "/authorize" ||
		q.Get("redirect_uri") != redirect || q.Get("resource") != issuer+"/mcp" || q.Get("scope") != "tools:read" ||
		q.Get("code_challenge_method") != "S256" || len(challenge) != 43 || len(q.Get("state")) != 43 {
		t.Fatal("authorization is not fully bound")
	}
	if _, e = attempt.Finish(t.Context(), func() error { return nil }); e == nil || exchanges.Load() != 0 {
		t.Fatal("token exchange occurred before consent")
	}
	invalid := url.Values{"state": {"different"}, "iss": {issuer}, "code": {"only-browser-code"}}
	if e = attempt.StageCallback(invalid.Encode()); e == nil {
		t.Fatal("wrong state accepted")
	}
	ready := url.Values{"state": {q.Get("state")}, "iss": {issuer}, "code": {"only-browser-code"}}
	if e = attempt.StageCallback(ready.Encode()); e != nil || exchanges.Load() != 0 {
		t.Fatal("stage must not call token endpoint", e)
	}
	if e = attempt.StageCallback(ready.Encode()); e == nil {
		t.Fatal("callback already staged")
	}
	a, e := attempt.Finish(t.Context(), func() error { return nil })
	if e != nil || a.Bearer() != "issued-just-once" || exchanges.Load() != 1 {
		t.Fatal("explicit completion must exchange once", e, exchanges.Load())
	}
	if _, e = attempt.Finish(t.Context(), func() error { return nil }); e == nil || exchanges.Load() != 1 {
		t.Fatal("attempt was replayed")
	}
}

func TestBrowserOAuthRejectsInvalidConsentAndMakesDenialTerminal(t *testing.T) {
	const issuer = "https://owned.test:443"
	makeAttempt := func() *BrowserOAuthAttempt {
		return &BrowserOAuthAttempt{p: &NativeOAuthProfile{issuer: issuer}, metadata: nativeOAuthMetadata{requireIssuer: true}, state: "original", deadline: time.Now().Add(time.Minute)}
	}
	for _, raw := range []string{"state=original&code=valid", "state=original&iss=https%3A%2F%2Fother.test&code=valid",
		"state=original&state=second&iss=" + url.QueryEscape(issuer) + "&code=valid",
		"state=original&iss=" + url.QueryEscape(issuer) + "&code=valid&error=access_denied"} {
		a := makeAttempt()
		if e := a.StageCallback(raw); e == nil || a.Status() != "waiting" {
			t.Fatalf("invalid callback had an effect: %v", e)
		}
	}
	a := makeAttempt()
	deny := url.Values{"state": {"original"}, "iss": {issuer}, "error": {"access_denied"}}
	if e := a.StageCallback(deny.Encode()); e != nil || a.Status() != "denied" {
		t.Fatal("explicit denial is not terminal", e)
	}
	if e := a.StageCallback(url.Values{"state": {"original"}, "iss": {issuer}, "code": {"late-code"}}.Encode()); e == nil {
		t.Fatal("denied callback accepted later code")
	}
	if _, e := a.Finish(t.Context(), func() error { return nil }); e == nil {
		t.Fatal("denied authorization reached exchange")
	}
	expired := makeAttempt()
	expired.deadline = time.Now().Add(-time.Second)
	if e := expired.StageCallback(deny.Encode()); e == nil || expired.Status() != "expired" {
		t.Fatal("expired callback did not refuse", e)
	}
}

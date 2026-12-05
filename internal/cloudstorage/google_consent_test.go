package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGoogleConsentExchangeRestrictsScopeStateAndSecrets(t *testing.T) {
	var exchanges atomic.Int32
	var unsafe atomic.Bool
	var broad atomic.Bool
	var challenge atomic.Value
	mock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		if r.Method != "POST" || r.URL.String() != "/token" || r.ParseForm() != nil {
			unsafe.Store(true)
		}
		f := r.PostForm
		s := sha256.Sum256([]byte(f.Get("code_verifier")))
		if f.Get("client_secret") != "sample-client-secret" || f.Get("code") != "fixture-code" ||
			f.Get("redirect_uri") != "https://happy.test/api/cloud-storage/google/oauth/callback" ||
			f.Get("grant_type") != "authorization_code" || base64.RawURLEncoding.EncodeToString(s[:]) != challenge.Load().(string) {
			unsafe.Store(true)
		}
		scope := "https://www.googleapis.com/auth/drive.file"
		if broad.Load() {
			scope += " https://www.googleapis.com/auth/drive"
		}
		fmt.Fprintf(w, `{"access_token":"fixture-access-token","expires_in":3600,"token_type":"Bearer","scope":%q}`, scope)
	}))
	defer mock.Close()
	o, err := newGoogleConsent("sample.apps.googleusercontent.com", "sample-client-secret", "https://happy.test/api/cloud-storage/google/oauth/callback", mock.URL+"/token", mock.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	start := func() (url.Values, *regionalConsent) {
		u, handle, err := o.begin("owner", now)
		if err != nil {
			t.Fatal(err)
		}
		p, err := url.Parse(u)
		if err != nil || p.Host != "accounts.google.com" || strings.Contains(u, "sample-client-secret") {
			t.Fatal("invalid authorize URL")
		}
		q := p.Query()
		if q.Get("scope") != "https://www.googleapis.com/auth/drive.file" || q.Get("access_type") != "online" ||
			q.Get("include_granted_scopes") != "" || q.Get("code_challenge_method") != "S256" {
			t.Fatal("incorrect scope or proof-key settings")
		}
		challenge.Store(q.Get("code_challenge"))
		return q, handle
	}
	q, h := start()
	if _, err := o.exchange(context.Background(), h, "other", q.Get("state"), "fixture-code", now); err == nil || exchanges.Load() != 0 {
		t.Fatal("wrong owner reached Google")
	}
	g, err := o.exchange(context.Background(), h, "owner", q.Get("state"), "fixture-code", now)
	if err != nil || g.token != "fixture-access-token" || !g.expires.Equal(now.Add(time.Hour)) || unsafe.Load() {
		t.Fatal("valid proof key exchange failed", err)
	}
	if g.String() == g.token || strings.Contains(fmt.Sprintf("%+v", g), g.token) || strings.Contains(fmt.Sprintf("%+v", o), "sample-client-secret") {
		t.Fatal("credential leaked to formatting")
	}
	if _, err := o.exchange(context.Background(), h, "owner", q.Get("state"), "fixture-code", now); err == nil || exchanges.Load() != 1 {
		t.Fatal("code replay reached Google")
	}
	broad.Store(true)
	q, h = start()
	if _, err := o.exchange(context.Background(), h, "owner", q.Get("state"), "fixture-code", now); err == nil || exchanges.Load() != 2 {
		t.Fatal("broad response token accepted")
	}
}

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
	"testing"
	"time"
)

func TestDropboxOnlineConsentBindsExactScopesAndSession(t *testing.T) {
	var challenge string
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/token" || r.URL.RawQuery != "" || r.Method != "POST" {
			t.Error("unexpected token request")
			w.WriteHeader(400)
			return
		}
		r.ParseForm()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if challenge != base64.RawURLEncoding.EncodeToString(sum[:]) || r.PostForm.Get("code") != "fixture-code" {
			t.Error("proof key not bound")
		}
		fmt.Fprint(w, `{"access_token":"fixture-token","token_type":"bearer","scope":"files.content.read files.metadata.read","expires_in":14400}`)
	}))
	defer peer.Close()
	o, e := newDropboxConsent("owned_app", "private-app-secret", "https://happy.test/api/cloud-storage/dropbox/oauth/callback", peer.URL+"/oauth2/token", peer.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	start, h, e := o.begin("owner", now)
	u, err := url.Parse(start)
	if e != nil || err != nil || u.Host != "www.dropbox.com" || u.Query().Get("token_access_type") != "online" || strings.Contains(start, "private-app-secret") {
		t.Fatal("unsafe consent", e)
	}
	challenge = u.Query().Get("code_challenge")
	st := u.Query().Get("state")
	if _, e = o.exchange(context.Background(), h, "different", st, "fixture-code", now); e == nil {
		t.Fatal("wrong session accepted")
	}
	if got, e := o.exchange(context.Background(), h, "owner", st, "fixture-code", now); e != nil || got.token != "fixture-token" {
		t.Fatal("exchange rejected", e)
	}
	if _, e = o.exchange(context.Background(), h, "owner", st, "fixture-code", now); e == nil {
		t.Fatal("replayed")
	}
}

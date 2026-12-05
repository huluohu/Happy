package onedrive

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
)

func TestReadOnlyConsentBindsSessionAndConsumesOnce(t *testing.T) {
	var exchanges atomic.Int32
	var challenge string
	const callback = "https://happy.example.test/api/onedrive/oauth/callback"
	svc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		if r.Method != "POST" || r.URL.Path != "/consumers/oauth2/v2.0/token" {
			t.Error("incorrect token endpoint")
			w.WriteHeader(400)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		sha := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if r.Form.Get("scope") != "Files.Read" || r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("client_id") != "happy-app" || r.Form.Get("redirect_uri") != callback || r.Form.Get("code") != "fixture-code" || base64.RawURLEncoding.EncodeToString(sha[:]) != challenge {
			t.Errorf("incorrect grant submission")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"token_type":"Bearer","scope":"Files.Read","expires_in":3600,"access_token":"fixture-read-token"}`)
	}))
	defer svc.Close()
	issuer, err := newOAuth(svc.URL+"/consumers/oauth2/v2.0", "happy-app", "fixture-app-secret", callback, svc.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	start, err := issuer.Start("owner-session")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start.URL)
	if err != nil || u.Path != "/consumers/oauth2/v2.0/authorize" {
		t.Fatalf("unexpected authorization endpoint: %v", err)
	}
	q := u.Query()
	challenge = q.Get("code_challenge")
	if q.Get("scope") != "Files.Read" || q.Get("client_id") != "happy-app" || q.Get("redirect_uri") != callback || q.Get("response_mode") != "query" || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || len(challenge) < 43 || q.Get("state") == "" || strings.Contains(start.URL, "fixture-app-secret") {
		t.Fatal("authorization request exceeded/broke expected parameters")
	}
	if _, err = start.Exchange(context.Background(), "other-session", q.Get("state"), "fixture-code"); err == nil {
		t.Fatal("another session was allowed")
	}
	if _, err = start.Exchange(context.Background(), "owner-session", "another-state", "fixture-code"); err == nil {
		t.Fatal("another state was allowed")
	}
	if n := exchanges.Load(); n != 0 {
		t.Fatalf("sent %d unapproved requests", n)
	}
	grant, err := start.Exchange(context.Background(), "owner-session", q.Get("state"), "fixture-code")
	if err != nil || grant.AccessToken != "fixture-read-token" {
		t.Fatalf("grant rejected: %v", err)
	}
	if _, err = start.Exchange(context.Background(), "owner-session", q.Get("state"), "fixture-code"); err == nil {
		t.Fatal("used grant was replayed")
	}
	if n := exchanges.Load(); n != 1 {
		t.Fatalf("sent %d token requests", n)
	}
}

func TestReadReconnectRejectsReturnedWriteScopeWithoutGraphAccess(t *testing.T) {
	var calls, graph atomic.Int32
	svc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/consumers/oauth2/v2.0/token":
			n := calls.Add(1)
			if e := r.ParseForm(); e != nil || r.Form.Get("scope") != "Files.Read" {
				t.Error("readonly reconnect requested another scope")
				w.WriteHeader(400)
				return
			}
			switch n {
			case 1, 5:
				fmt.Fprint(w, `{"token_type":"Bearer","scope":"Files.Read","expires_in":3600,"access_token":"read-only-token"}`)
			case 2:
				fmt.Fprint(w, `{"token_type":"Bearer","scope":"Files.Read Files.ReadWrite","expires_in":3600,"access_token":"must-not-use-broad-token"}`)
			case 3:
				fmt.Fprint(w, `{"token_type":"Bearer","scope":"Files.ReadWrite","scope":"Files.Read","expires_in":3600,"access_token":"must-not-use-duplicate-key"}`)
			case 4:
				fmt.Fprint(w, `{"token_type":"Bearer","scope":"Files.ReadWrite","SCOPE":"Files.Read","expires_in":3600,"access_token":"must-not-use-alias-key"}`)
			default:
				t.Error("unexpected credential exchange")
				w.WriteHeader(403)
			}
		case "/v1.0/drives/drive/items/folder":
			graph.Add(1)
			if r.Header.Get("Authorization") != "Bearer read-only-token" {
				t.Error("Graph request used ambiguous token")
				w.WriteHeader(403)
				return
			}
			fmt.Fprint(w, `{"id":"folder","name":"folder","folder":{},"parentReference":{"id":"root","driveId":"drive"}}`)
		default:
			t.Errorf("unexpected provider route: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer svc.Close()
	oauth, e := newOAuth(svc.URL+"/consumers/oauth2/v2.0", "legacy-read-app", "fixture-read-secret", "https://happy.example.test/api/onedrive/oauth/callback", svc.Client().Transport)
	if e != nil {
		t.Fatal(e)
	}
	c, e := NewConnection(oauth, Config{GraphBase: svc.URL + "/v1.0", DownloadOrigin: "https://download.example", GraphTransport: svc.Client().Transport, DriveID: "drive", FolderID: "folder"})
	if e != nil {
		t.Fatal(e)
	}
	for n := 1; n <= 5; n++ {
		link, e := c.Begin("owner", "current-session")
		if e != nil {
			t.Fatal(e)
		}
		u, _ := url.Parse(link)
		if e = c.Stage(u.Query().Get("state"), "fixture-code"); e != nil {
			t.Fatal(e)
		}
		before := graph.Load()
		e = c.Confirm(context.Background(), "owner", "current-session")
		if n == 1 || n == 5 {
			if e != nil || graph.Load() != before+1 || !c.Status("owner", "current-session").Connected {
				t.Fatalf("proper read-only reconnect failed: %v", e)
			}
			if e = c.Disconnect("owner"); e != nil {
				t.Fatal(e)
			}
		} else if e == nil || graph.Load() != before || c.Status("owner", "current-session").Connected {
			t.Fatalf("ambiguous/widened read reconnect %d was not contained", n)
		}
	}
}

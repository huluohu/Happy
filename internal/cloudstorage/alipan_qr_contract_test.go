package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestAlipanOfficialQRContractOwnershipAndOnceOnlyExchange(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var mode, link, challenge string
	var polls, attempts int
	setMode := func(s string) { mu.Lock(); mode = s; mu.Unlock() }
	setLink := func(s string) { mu.Lock(); link = s; mu.Unlock() }
	pollCount := func() int { mu.Lock(); defer mu.Unlock(); return polls }
	attemptCount := func() int { mu.Lock(); defer mu.Unlock(); return attempts }
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/authorize/qrcode":
			var in struct {
				Client    string   `json:"client_id"`
				Scopes    []string `json:"scopes"`
				Challenge string   `json:"code_challenge"`
				Method    string   `json:"code_challenge_method"`
			}
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&in) != nil || in.Client != "fixtureApp" ||
				len(in.Scopes) != 2 || in.Scopes[0] != "user:base" || in.Scopes[1] != "file:all:read" ||
				len(in.Challenge) != 43 || in.Method != "S256" {
				t.Error("bad approved QR request")
			}
			challenge = in.Challenge
			fmt.Fprintf(w, `{"qrCodeUrl":%q,"sid":"fixtureSID"}`, link)
		case "/oauth/qrcode/fixtureSID/status":
			polls++
			if r.Method != "GET" || r.Header.Get("Authorization") != "" {
				t.Error("bad status request")
			}
			if mode == "scan" {
				fmt.Fprint(w, `{"status":"ScanSuccess"}`)
				return
			}
			if mode == "premature" {
				fmt.Fprint(w, `{"status":"ScanSuccess","authCode":"premature"}`)
				return
			}
			fmt.Fprint(w, `{"status":"LoginSuccess","authCode":"fixtureCode"}`)
		case "/oauth/access_token":
			attempts++
			var in map[string]string
			if e := json.NewDecoder(r.Body).Decode(&in); e != nil {
				t.Error(e)
			}
			proof := sha256.Sum256([]byte(in["code_verifier"]))
			if r.Method != "POST" || len(in) != 4 || in["client_id"] != "fixtureApp" || in["grant_type"] != "authorization_code" ||
				in["code"] != "fixtureCode" || len(in["code_verifier"]) != 43 || base64.RawURLEncoding.EncodeToString(proof[:]) != challenge {
				t.Error("unbound authorization code redemption")
			}
			if mode == "lost" {
				w.WriteHeader(503)
				return
			}
			fmt.Fprint(w, `{"token_type":"Bearer","access_token":"fixtureOwnedToken","expires_in":3600,"refresh_token":"ignore-this"}`)
		default:
			t.Error("unqualified vendor endpoint")
			w.WriteHeader(404)
		}
	}))
	defer peer.Close()
	setLink(peer.URL + "/signed-scan-view")
	a, e := newAlipanQRContract(peer.URL, peer.URL, "fixtureApp", peer.Client().Transport, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	stage := func() *alipanQRPending {
		t.Helper()
		p, e := a.begin(ctx, "owner")
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	p := stage()
	if _, e := a.poll(ctx, p, "not-owner", p.key); e == nil || pollCount() != 0 {
		t.Fatal("another session could poll")
	}
	setMode("scan")
	if s, e := a.poll(ctx, p, "owner", p.key); e != nil || s.State != "ScanSuccess" || attemptCount() != 0 || pollCount() != 1 {
		t.Fatal(s, e)
	}
	if _, e := a.poll(ctx, p, "owner", p.key); e != nil || pollCount() != 1 {
		t.Fatal("unbounded polling")
	}
	now = now.Add(2 * time.Second)
	setMode("success")
	if s, e := a.poll(ctx, p, "owner", p.key); e != nil || s.State != "LoginSuccess" || attemptCount() != 1 {
		t.Fatal(s.State, e)
	}
	if _, e := a.poll(ctx, p, "owner", p.key); e == nil || attemptCount() != 1 {
		t.Fatal("exchanged twice")
	}
	p = stage()
	setMode("premature")
	if _, e := a.poll(ctx, p, "owner", p.key); e == nil || attemptCount() != 1 {
		t.Fatal("redeemed before consent")
	}
	p = stage()
	setMode("lost")
	if _, e := a.poll(ctx, p, "owner", p.key); e == nil {
		t.Fatal("uncertain grant accepted")
	}
	now = now.Add(3 * time.Second)
	if _, e := a.poll(ctx, p, "owner", p.key); e == nil || attemptCount() != 2 {
		t.Fatal("retried unknown exchange")
	}
	p = stage()
	p.erase()
	if _, e := a.poll(ctx, p, "owner", p.key); e == nil || attemptCount() != 2 {
		t.Fatal("polled after stop")
	}
	setLink("https://other.example/capture")
	if _, e := a.begin(ctx, "owner"); e == nil {
		t.Fatal("accepted wrong QR origin")
	}
}

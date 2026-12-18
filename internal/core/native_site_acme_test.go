package core

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNativeSiteACMERenewalNoticeRetainsConfirmedActivation(t *testing.T) {
	failure := errors.New("acme_auto_activation_not_confirmed")
	const activated = "Website HTTPS certificate renewed and activated."
	for _, tt := range []struct {
		name              string
		changed, canceled bool
		err               error
		want              string
	}{
		{"terminal activation", true, false, nil, activated},
		{"no change", false, false, nil, ""},
		{"partial activation", true, false, failure, activated + " Later renewal progress could not be confirmed (acme_auto_activation_not_confirmed); no automatic replay."},
		{"no confirmed activation", false, false, failure, "Website ACME renewal not confirmed (acme_auto_activation_not_confirmed); no automatic replay."},
		{"redacted later error", true, false, errors.New("fixture private diagnostic"), activated + " Later renewal progress could not be confirmed (acme_auto_not_admitted); no automatic replay."},
		{"shutdown after activation", true, true, failure, activated},
		{"shutdown without activation", false, true, failure, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := nativeSiteACMERenewalNotice(tt.changed, tt.err, tt.canceled); got != tt.want {
				t.Fatalf("notice = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNativeSiteACMEReverseProxyKeepsOneAuthority(t *testing.T) {
	const origin = "owned.test:18443"
	var accepted atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != origin || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("X-Happy-Owner") != "" {
			t.Error("unexpected authority or private headers")
		}
		accepted.Add(1)
		w.Header().Set("Set-Cookie", "untrusted=1")
		_, _ = io.WriteString(w, "website")
	}))
	defer backend.Close()
	h, close := newNativeSiteProxy(origin, backend.Listener.Addr().String())
	defer close()
	for _, c := range []struct {
		host, method, path string
		code               int
	}{
		{origin, "GET", "/page", 200}, {origin, "HEAD", "/page", 200}, {"foreign.test:18443", "GET", "/page", 421},
		{origin, "POST", "/page", 405}, {origin, "GET", "/api/state", 404}, {origin, "GET", "/.well-known/acme-challenge/fake", 404},
		{origin, "GET", "/pa%67e", 400}, {origin, "GET", "/page?change=maybe", 400},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Host = c.host
		r.Header.Set("Cookie", "private")
		r.Header.Set("Authorization", "private")
		r.Header.Set("X-Forwarded-Host", "private")
		r.Header.Set("X-Happy-Owner", "private")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code || w.Header().Get("Set-Cookie") != "" || (c.code == 200 && c.method == "GET" && !strings.Contains(w.Body.String(), "website")) {
			t.Fatalf("%s %s got %d %q", c.method, c.path, w.Code, w.Body.String())
		}
	}
	absolute := httptest.NewRequest("GET", "https://"+origin+"/page", nil)
	rejected := httptest.NewRecorder()
	h.ServeHTTP(rejected, absolute)
	if rejected.Code != 400 {
		t.Fatal("absolute-form target was forwarded")
	}
	if accepted.Load() != 2 {
		t.Fatalf("unexpected calls %d", accepted.Load())
	}
}

func TestNativeSiteACMEProfilePinsAddressesAndDistinctPrivateInputs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux profile")
	}
	root := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(root, "site.json")
	cfg := nativeSiteACMEProfile{Version: 1, Listen: "127.0.0.1:18443", Origin: "https://owned.test:18443",
		Upstream: "127.0.0.1:18080", TLSInput: filepath.Join(root, "tls.json"), RenewalPolicy: filepath.Join(root, "renewal.json"), HTTP01: "127.0.0.1:18081"}
	put := func(p nativeSiteACMEProfile) {
		t.Helper()
		b, _ := json.Marshal(p)
		if e := os.WriteFile(file, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	put(cfg)
	if _, _, e := readNativeSiteACMEProfile(file); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*nativeSiteACMEProfile){
		func(c *nativeSiteACMEProfile) { c.Listen = "0.0.0.0:18443" },
		func(c *nativeSiteACMEProfile) { c.Upstream = "10.1.2.3:18080" },
		func(c *nativeSiteACMEProfile) { c.Upstream = c.HTTP01 },
		func(c *nativeSiteACMEProfile) { c.Origin = "https://owned.test:18080" },
		func(c *nativeSiteACMEProfile) { c.Origin = "https://127.0.0.1:18443" },
		func(c *nativeSiteACMEProfile) { c.RenewalPolicy = c.TLSInput },
	} {
		bad := cfg
		change(&bad)
		put(bad)
		if _, _, e := readNativeSiteACMEProfile(file); e == nil {
			t.Fatal("unsafe input was accepted")
		}
	}
}

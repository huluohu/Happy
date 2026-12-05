package core

import (
	"context"
	"crypto/tls"
	"happy.local/happy/internal/identity"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func syntheticBusinessRuntime(t *testing.T) (*businessAuthRuntime, Spec) {
	t.Helper()
	pw := identity.NewPasswords(func(string) (bool, error) { return false, nil })
	v, e := pw.Hash("correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	s := Spec{Name: "business", Kind: "http", Listen: "127.0.0.1:18888", HTTPHost: "business.test:18888", Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic", ExcludedPaths: []string{"/public"}}}
	b := newBusinessAuthRuntime(s, "visitor", v, func() bool { return true })
	t.Cleanup(b.close)
	return b, s
}
func TestBusinessAuthRuntimeFailsClosedAndStripsCredentials(t *testing.T) {
	b, s := syntheticBusinessRuntime(t)
	for _, tc := range []struct {
		tls, auth, duplicate bool
		path                 string
		want                 int
	}{{false, true, false, "/", 426}, {true, false, false, "/", 401}, {true, true, true, "/", 401}, {true, true, false, "/", 200}, {true, false, false, "/public/file", 200}} {
		r := httptest.NewRequest("GET", tc.path, nil)
		if tc.tls {
			r.TLS = &tls.ConnectionState{}
		} else {
			r.TLS = nil
		}
		if tc.auth {
			r.SetBasicAuth("visitor", "correct horse synthetic business password")
		}
		if tc.duplicate {
			r.Header.Add("Authorization", r.Header.Get("Authorization"))
		}
		r.AddCookie(&http.Cookie{Name: b.cookieName, Value: "opaque"})
		w := httptest.NewRecorder()
		out, release, ok := b.gate(w, r, s)
		defer release()
		if ok {
			if out.Header.Get("Authorization") != "" || out.Header.Get("Cookie") != "" {
				t.Fatal("credentials reached backend")
			}
		} else if w.Code != tc.want {
			t.Fatal("wrong denial", w.Code, tc.want)
		}
		if ok != (tc.want == 200) {
			t.Fatal("wrong gate", tc)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cache protection missing")
		}
	}
	var missing *businessAuthRuntime
	w := httptest.NewRecorder()
	_, release, ok := missing.gate(w, httptest.NewRequest("GET", "/public", nil), s)
	release()
	if ok || w.Code != 503 {
		t.Fatal("missing runtime allowed public exclusion")
	}
}
func TestBusinessAuthRuntimeCloseCancelsInflightLease(t *testing.T) {
	b, s := syntheticBusinessRuntime(t)
	r := httptest.NewRequest("GET", "/", nil)
	r.TLS = &tls.ConnectionState{}
	r.SetBasicAuth("visitor", "correct horse synthetic business password")
	out, release, ok := b.gate(httptest.NewRecorder(), r, s)
	if !ok {
		t.Fatal("gate")
	}
	defer release()
	b.close()
	select {
	case <-out.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("lease cancellation timed out")
	}
	if out.Context().Err() != context.Canceled {
		t.Fatal("stream lease survived closure")
	}
}

func TestBusinessAuthBasicAllowsAuthenticatedPageAssets(t *testing.T) {
	b, s := syntheticBusinessRuntime(t)
	for i := 0; i < 12; i++ {
		r := httptest.NewRequest("GET", "/asset", nil)
		r.TLS = &tls.ConnectionState{}
		r.SetBasicAuth("visitor", "correct horse synthetic business password")
		w := httptest.NewRecorder()
		_, release, ok := b.gate(w, r, s)
		release()
		if !ok {
			t.Fatalf("valid asset request %d denied", i+1)
		}
	}
}

func TestBusinessAuthProofQueueCapacityIsRetryableNotCredentialFailure(t *testing.T) {
	b, s := syntheticBusinessRuntime(t)
	for i := 0; i < cap(businessVerifyBudget); i++ {
		businessVerifyBudget <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(businessVerifyBudget); i++ {
			<-businessVerifyBudget
		}
	}()
	r := httptest.NewRequest("GET", "/", nil)
	r.TLS = &tls.ConnectionState{}
	r.SetBasicAuth("visitor", "correct horse synthetic business password")
	w := httptest.NewRecorder()
	_, release, ok := b.gate(w, r, s)
	release()
	if ok || w.Code != 503 || w.Header().Get("Retry-After") == "" || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatal("bounded capacity became credential rejection", w.Code, w.Header())
	}
}

package core

import (
	"crypto/tls"
	"happy.local/happy/internal/testfixture"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBusinessAuthDDNSUnknownCancelsExistingLease(t *testing.T) {
	g, p := credentialGateway(t)
	provider := testfixture.NewDDNSProvider()
	dns := httptest.NewServer(provider)
	defer dns.Close()
	applyShared(t, g, p, fixtureSpec(strings.TrimPrefix(dns.URL, "http://")), "review-dns-config")
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	s := Spec{Name: "business", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
	stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := g.Execute(p, plan.ID, "review-auth-before-dns"); e != nil {
		t.Fatal(e)
	}
	b := g.businessAuthRuntimes[s.Name]
	r := httptest.NewRequest("GET", "/", nil)
	r.TLS = &tls.ConnectionState{}
	r.SetBasicAuth("visitor", "correct horse synthetic business password")
	out, release, ok := b.gate(httptest.NewRecorder(), r, s)
	defer release()
	if !ok {
		t.Fatal("gate failed")
	}
	dnsPlan, e := g.PreviewDDNSFixture(p, "fixture-dns")
	if e != nil {
		t.Fatal(e)
	}
	g.writer = &failingWriter{path: g.path, at: 2, after: true}
	if _, e = g.Execute(p, dnsPlan.ID, "review-dns-unknown"); e == nil {
		t.Fatal("missing fault")
	}
	select {
	case <-out.Context().Done():
	case <-time.After(100 * time.Millisecond):
		t.Fatal("unknown persistence left an active lease")
	}
}

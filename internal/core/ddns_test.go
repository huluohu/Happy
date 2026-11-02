package core

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func fixtureSpec(endpoint string) Spec {
	return Spec{Kind: "ddns", Name: "fixture-dns", Enabled: true, DDNS: &DDNSConfig{Provider: "fixture-v1", Endpoint: endpoint, Domain: "home.example.test", IPv4: "192.0.2.8", IPv6: "2001:db8::8", TTL: 300}}
}
func TestDDNSFixtureValidationAndNoSideFieldEscape(t *testing.T) {
	good := fixtureSpec("127.0.0.1:18889")
	if e := validate(good); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*Spec){
		func(s *Spec) { s.DDNS = nil }, func(s *Spec) { s.DDNS.Provider = "cloudflare" }, func(s *Spec) { s.DDNS.Endpoint = "localhost:18889" }, func(s *Spec) { s.DDNS.Endpoint = "127.0.0.2:18889" }, func(s *Spec) { s.DDNS.Endpoint = "http://127.0.0.1:18889" }, func(s *Spec) { s.DDNS.Endpoint = "127.0.0.1:018889" }, func(s *Spec) { s.DDNS.Endpoint = "127.0.0.1:80" }, func(s *Spec) { s.DDNS.Domain = "*.example.test" }, func(s *Spec) { s.DDNS.Domain = "example.test/" }, func(s *Spec) { s.DDNS.Domain = "example.test." }, func(s *Spec) { s.DDNS.Domain = "a_.test" }, func(s *Spec) { s.DDNS.Domain = "single" }, func(s *Spec) { s.DDNS.Domain = strings.Repeat("a", 64) + ".test" }, func(s *Spec) { s.DDNS.Domain = "私密.test" }, func(s *Spec) { s.DDNS.IPv4 = ""; s.DDNS.IPv6 = "" }, func(s *Spec) { s.DDNS.IPv4 = "2001:db8::8" }, func(s *Spec) { s.DDNS.IPv6 = "192.0.2.8" }, func(s *Spec) { s.DDNS.IPv6 = "::ffff:192.0.2.8" }, func(s *Spec) { s.DDNS.IPv6 = "fe80::1%en0" }, func(s *Spec) { s.DDNS.IPv4 = "0.0.0.0" }, func(s *Spec) { s.DDNS.IPv6 = "ff02::1" }, func(s *Spec) { s.DDNS.TTL = 1 }, func(s *Spec) { s.DDNS.TTL = 86401 }, func(s *Spec) { s.Listen = "127.0.0.1:18080" }, func(s *Spec) { s.Target = "127.0.0.1:18081" }, func(s *Spec) { s.TLSRootPEM = "PRIVATE-MARKER" }, func(s *Spec) { s.Kind = "tcp"; s.Listen = "127.0.0.1:18080"; s.Target = "127.0.0.1:18081" },
	} {
		s := copySpec(good)
		change(&s)
		if e := validate(s); e == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
}
func TestDDNSFixtureConfigPreviewCopyAndRestartNeverCallProvider(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); http.Error(w, "must not call", 500) }))
	defer server.Close()
	g := openTest(t)
	path := g.path
	s := fixtureSpec(strings.TrimPrefix(server.URL, "http://"))
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	s.DDNS.IPv4 = "192.0.2.99"
	p.After.DDNS.Domain = "changed.example.test"
	j, e := g.Execute(owner, p.ID, "fixture-config")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	stored, _ := g.Snapshot(owner)
	if stored.Version != 1 || stored.Services[0].DDNS.IPv4 != "192.0.2.8" || stored.Services[0].DDNS.Domain != "home.example.test" || stored.Runtime["fixture-dns"] != "ddns_fixture_configured" || len(g.forwards) != 0 || calls.Load() != 0 {
		t.Fatal(stored, calls.Load())
	}
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	restored, _ := g.Snapshot(owner)
	if restored.Runtime["fixture-dns"] != "ddns_fixture_configured" || calls.Load() != 0 {
		t.Fatal(restored, calls.Load())
	}
}

func TestDDNSFixtureCanonicalApprovalAndConfigLimits(t *testing.T) {
	g := openTest(t)
	s := fixtureSpec("127.0.0.1:18889")
	s.DDNS.IPv6 = "2001:0DB8:0:0:0:0:0:8"
	p, e := g.Preview(owner, s)
	if e != nil || p.After.DDNS.IPv6 != "2001:db8::8" {
		t.Fatal(p, e)
	}
	if _, e = g.Execute(owner, p.ID, "canonical-save"); e != nil {
		t.Fatal(e)
	}
	if digest(g.state.Services[0]) != p.Digest {
		t.Fatal("approved canonical digest changed")
	}
	for i := 1; i < 8; i++ {
		s := fixtureSpec("127.0.0.1:18889")
		s.Name = fmt.Sprintf("fixture-%d", i)
		p, e = g.Preview(owner, s)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(owner, p.ID, fmt.Sprintf("save-fixture-%d", i)); e != nil {
			t.Fatal(e)
		}
	}
	s = fixtureSpec("127.0.0.1:18889")
	s.Name = "ninth-fixture"
	if _, e = g.Preview(owner, s); e == nil {
		t.Fatal("accepted ninth fixture")
	}
	s = Spec{Name: "fixture-dns", Kind: "tcp", Enabled: true, Listen: "127.0.0.1:18887", Target: "127.0.0.1:18888"}
	_, e = g.Preview(owner, s)
	code(t, e, "ddns_kind_conflict")
}

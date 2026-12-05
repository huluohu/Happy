package oidcauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func TestReviewExplicitEmptyAZP(t *testing.T) {
	f, c := fixture(t)
	f.mutate = func(claims map[string]any) { claims["azp"] = "" }
	cb := authorize(t, f, c, "A")
	if v, e := c.Complete(context.Background(), "A", cb); e == nil {
		t.Fatalf("signed explicit empty azp accepted (verified=%v)", v.Verified())
	}
}

func TestReviewCanceledJWKSWaiterReturnsPromptly(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &issuerFixture{t: t, key: key, codes: map[string]url.Values{}, kid: "one", published: "one"}
	entered, release := make(chan struct{}), make(chan struct{})
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		f.serve(w, r)
	}))
	defer f.server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	base := f.server.URL
	ip := netip.MustParseAddr("127.0.0.1")
	c, e := New(Config{ProviderID: "synthetic", Issuer: base, ClientID: "client", RedirectURI: "http://127.0.0.1:43127/callback", AuthorizationEndpoint: base + "/authorize", TokenEndpoint: base + "/token", JWKSURI: base + "/keys", Algorithms: []string{"EdDSA"}}, NetworkPolicy{RootCAs: roots, Endpoints: map[string][]netip.Addr{base + "/.well-known/openid-configuration": {ip}, base + "/token": {ip}, base + "/keys": {ip}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	a := authorize(t, f, c, "A")
	b := authorize(t, f, c, "B")
	one := make(chan error, 1)
	go func() { _, e := c.Complete(context.Background(), "A", a); one <- e }()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	two := make(chan error, 1)
	go func() { _, e := c.Complete(ctx, "B", b); two <- e }()
	deadline := time.Now().Add(time.Second)
	for {
		f.mu.Lock()
		n := f.requests
		f.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			<-one
			<-two
			t.Fatal("second exchange not reached")
		}
		time.Sleep(time.Millisecond)
	}
	// Give the completed second token response time to enter the mutex wait.
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case e := <-two:
		close(release)
		<-one
		if e == nil {
			t.Fatal("canceled waiter accepted")
		}
	case <-time.After(150 * time.Millisecond):
		close(release)
		<-one
		<-two
		t.Fatal("canceled Complete remained blocked behind another flow's JWKS HTTP request")
	}
}

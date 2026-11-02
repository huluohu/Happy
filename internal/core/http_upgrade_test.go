package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func upgradeWire(t *testing.T, listen, authority, method, path, headers, body string) (int, http.Header, string) {
	t.Helper()
	c, e := net.DialTimeout("tcp", listen, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%s\r\n%s", method, path, authority, headers, body)
	r, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if e != nil {
		t.Fatal(e)
	}
	data, _ := io.ReadAll(r.Body)
	r.Body.Close()
	return r.StatusCode, r.Header, string(data)
}
func TestFrontendUpgradeSamePortAndPathBoundary(t *testing.T) {
	g, p, a, certs, _, d := frontendSNISetup(t)
	d.HTTPHosts = []string{}
	d.RedirectHosts = []string{"business.test"}
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	if len(plan.TLS.RedirectHosts) != 1 || len(plan.TLS.Routes) != 2 {
		t.Fatal("incomplete redirect review", plan.TLS)
	}
	plan.TLS.RedirectHosts[0] = "second.test"
	plan.TLS.Routes[0].Plaintext = "allow"
	if j, e := g.ExecuteFrontendTLS(p, plan.ID, "domain-upgrade"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	status, h, _ := upgradeWire(t, a.Listen, a.HTTPHost, "GET", "/%E4%B8%AD?x=a%2Bb&x=2", "X-Forwarded-Host: evil.test\r\nX-Forwarded-Proto: https\r\n", "")
	want := "https://" + a.HTTPHost + "/%E4%B8%AD?x=a%2Bb&x=2"
	if status != 308 || h.Get("Location") != want || h.Get("Cache-Control") != "no-store" {
		t.Fatal(status, h, want)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certs[0])
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", a.Listen)
	}}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 1 || r.URL.Host != a.HTTPHost || r.URL.Scheme != "https" {
			return fmt.Errorf("unapproved redirect")
		}
		return nil
	}}
	response, e := client.Get("http://" + a.HTTPHost + "/%E4%B8%AD?x=a%2Bb&x=2")
	if e != nil {
		t.Fatal(e)
	}
	content, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(content) != "owned-upstream" || response.Request.URL.Scheme != "https" {
		t.Fatal(response.Status, string(content))
	}
	restricted := a
	restricted.Name = "upgrade-private"
	restricted.HTTPPathPrefix = "/private"
	restricted.HTTPPlaintext = &HTTPPlaintextPolicy{Mode: "deny"}
	rp, e := g.Preview(p, restricted)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, rp.ID, "private-deny"); e != nil {
		t.Fatal(e)
	}
	if s, _, _ := upgradeWire(t, a.Listen, a.HTTPHost, "GET", "/private/record", "", ""); s != 426 {
		t.Fatal("path deny bypass", s)
	}
	restricted.Enabled = false
	rp, e = g.Preview(p, restricted)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, rp.ID, "stop-private"); e != nil {
		t.Fatal(e)
	}
	if s, _, _ := upgradeWire(t, a.Listen, a.HTTPHost, "GET", "/private/record", "", ""); s != 503 {
		t.Fatal("stopped path fell back", s)
	}
	state, _ := g.Snapshot(p)
	if state.Schema != 7 {
		t.Fatal("missing schema7", state.Schema)
	}
	d.Version = state.Version
	d.RedirectHosts = nil
	if _, e = g.PreviewFrontendTLS(p, d); e == nil {
		t.Fatal("legacy client erased redirect policy")
	}
}
func TestFrontendUpgradeRejectsUnsafeRequests(t *testing.T) {
	g, p, a, _, _, d := frontendSNISetup(t)
	d.RedirectHosts = []string{"business.test"}
	mixedCommit(t, g, p, d, "upgrade-denials")
	for _, tc := range []struct {
		method, path, headers, body string
		status                      int
	}{
		{"POST", "/", "", "", 405}, {"GET", "/", "Authorization: Bearer synthetic\r\n", "", 403}, {"GET", "/", "Cookie: synthetic=1\r\n", "", 403},
		{"GET", "/", "Content-Length: 1\r\n", "x", 400}, {"GET", "/a%2fb", "", "", 400}, {"GET", "/%252e%252e", "", "", 400}, {"GET", "//evil.test/", "", "", 400}, {"GET", "/?x=%0d%0aLocation%3aevil", "", "", 400},
		{"GET", "/", "Upgrade: websocket\r\n", "", 426},
	} {
		t.Run(tc.method+tc.path+tc.headers, func(t *testing.T) {
			s, h, _ := upgradeWire(t, a.Listen, a.HTTPHost, tc.method, tc.path, tc.headers, tc.body)
			if s != tc.status || h.Get("Location") != "" {
				t.Fatal(s, h)
			}
		})
	}
	for _, authority := range []string{"evil.test:18080", strings.Replace(a.HTTPHost, "business.test", "second.test", 1), "localhost:16666"} {
		s, h, _ := upgradeWire(t, a.Listen, authority, "GET", "/", "", "")
		if s < 400 || h.Get("Location") != "" {
			t.Fatal("unapproved authority", s, h)
		}
	}
}

func TestFrontendUpgradePathModeQueryAndLegacyProtection(t *testing.T) {
	g, p, a, _, _, d := frontendSNISetup(t)
	d.HTTPHosts = []string{"business.test"}
	d.RedirectHosts = []string{}
	mixedCommit(t, g, p, d, "upgrade-path-seed")
	route := a
	route.Name = "upgrade-only-path"
	route.HTTPPathPrefix = "/upgrade"
	route.HTTPPlaintext = &HTTPPlaintextPolicy{Mode: "redirect", Query: "drop"}
	plan, e := g.Preview(p, route)
	if e != nil {
		t.Fatal(e)
	}
	route.HTTPPlaintext.Mode = "deny"
	plan.After.HTTPPlaintext.Mode = "deny"
	if j, e := g.Execute(p, plan.ID, "upgrade-path-rule"); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	status, h, _ := upgradeWire(t, a.Listen, a.HTTPHost, "HEAD", "/upgrade/%E4%B8%AD?secret=synthetic", "", "")
	if status != 308 || h.Get("Location") != "https://"+a.HTTPHost+"/upgrade/%E4%B8%AD" {
		t.Fatal(status, h)
	}
	if status, _, _ := upgradeWire(t, a.Listen, a.HTTPHost, "GET", "/ordinary", "", ""); status != 200 {
		t.Fatal("sibling changed", status)
	}
	snapshot, _ := g.Snapshot(p)
	var current Spec
	for _, s := range snapshot.Services {
		if s.Name == "upgrade-only-path" {
			current = s
		}
	}
	omitted := current
	omitted.HTTPPlaintext = nil
	omitted.Enabled = false
	if _, e = g.Preview(p, omitted); e == nil {
		t.Fatal("legacy route omission weakened policy")
	}

	summary := SummarizeServices(snapshot.Services)
	for i := range summary {
		if summary[i].HTTPPlaintext != nil {
			summary[i].HTTPPlaintext.Mode = "deny"
		}
	}
	actual, _ := g.Snapshot(p)
	for _, s := range actual.Services {
		if s.Name == current.Name && s.HTTPPlaintext.Mode != "redirect" {
			t.Fatal("summary alias changed policy")
		}
	}
	state, _ := g.Snapshot(p)
	d.Version = state.Version
	d.RedirectHosts = []string{"business.test"}
	if _, e = g.PreviewFrontendTLS(p, d); e == nil {
		t.Fatal("overlapping allow/redirect domains accepted")
	}
	cp, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Upgrade Test Owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, cp.ID, "upgrade-schema-profile"); e != nil {
		t.Fatal(e)
	}
	disk, e := load(g.path)
	if e != nil || disk.Schema != 7 {
		t.Fatal("account schema downgrade", e)
	}
	raw, e := os.ReadFile(g.path)
	if e != nil || inspectRecoveryState(raw).Format == "invalid" {
		t.Fatal("schema7 inspection", e)
	}
}
func TestFrontendUpgradeUnknownClosesRedirectReception(t *testing.T) {
	for _, after := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			t.Run(fmt.Sprintf("%d-%t", at, after), func(t *testing.T) {
				g, p, a, _, _, d := frontendSNISetup(t)
				d.HTTPHosts = []string{}
				d.RedirectHosts = []string{"business.test"}
				mixedCommit(t, g, p, d, "upgrade-initial")
				state, _ := g.Snapshot(p)
				d.Version = state.Version
				d.RedirectHosts = []string{}
				plan, e := g.PreviewFrontendTLS(p, d)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				_, e = g.ExecuteFrontendTLS(p, plan.ID, "upgrade-uncertain")
				code(t, e, "outcome_unknown")
				if c, e := net.DialTimeout("tcp", a.Listen, 150*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("uncertainty retained redirect")
				}
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				if c, e := net.DialTimeout("tcp", a.Listen, 150*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("restart restored redirect without keys")
				}
			})
		}
	}
}
func TestFrontendUpgradeExpiryClosesRedirectAndWSS(t *testing.T) {
	g, p, a, d, public := mixedWebGateway(t, true)
	d.HTTPHosts = []string{}
	d.RedirectHosts = []string{"business.test"}
	mixedCommit(t, g, p, d, "upgrade-expiring")
	c, reader := mixedSocket(t, a.Listen, a.HTTPHost, public, true)
	defer c.Close()
	if s, h, _ := upgradeWire(t, a.Listen, a.HTTPHost, "GET", "/", "", ""); s != 308 || h.Get("Location") == "" {
		t.Fatal(s, h)
	}
	block, _ := pem.Decode(public)
	leaf, _ := x509.ParseCertificate(block.Bytes)
	time.Sleep(time.Until(leaf.NotAfter) + 150*time.Millisecond)
	mixedClosed(t, c, reader)
	if c, e := net.DialTimeout("tcp", a.Listen, 150*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("expired TLS target still redirected")
	}
}

func TestFrontendUpgradeStoppedProtectedRecipeCanPrecedeCertificate(t *testing.T) {
	g, p, a, _, _ := frontendConfiguredGateway(t)
	recipe := Spec{Kind: "http", Name: "upgrade-recipe", Listen: freeAddress(t), Target: a.Target, HTTPHost: "business.test:0", Enabled: false, HTTPPlaintext: &HTTPPlaintextPolicy{Mode: "redirect", Query: "preserve"}}
	_, port, _ := net.SplitHostPort(recipe.Listen)
	recipe.HTTPHost = net.JoinHostPort("business.test", port)
	plan, e := g.Preview(p, recipe)
	if e != nil {
		t.Fatal("cannot save stopped recipe before choosing its certificate", e)
	}
	if plan.After.FrontendProtocol != "https" {
		t.Fatal("recipe did not retain protected intent")
	}
	if _, e = g.Execute(p, plan.ID, "stopped-upgrade-recipe"); e != nil {
		t.Fatal(e)
	}
	recipe.Enabled = true
	if _, e = g.Preview(p, recipe); e == nil {
		t.Fatal("recipe opened without TLS policy")
	}
}

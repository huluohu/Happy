package server

import (
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type cfTransportProbe struct {
	owner error
	err   error
	calls int
	last  string
	ctx   context.Context
}

func (g *cfTransportProbe) CheckCloudflareDNSOwner(core.Principal) error { return g.owner }
func (g *cfTransportProbe) CloudflareDNSDescriptor(core.Principal) (core.CloudflareDNSCapability, error) {
	g.calls++
	return core.CloudflareDNSCapability{Provider: "cloudflare-v1", Credentials: []core.CloudflareDNSCredentialRef{}, MaxConcurrent: 2}, g.err
}
func (g *cfTransportProbe) PreviewCloudflareDNS(ctx context.Context, p core.Principal, n string, c bool) (core.CloudflareDNSReview, error) {
	g.calls++
	g.last = n
	g.ctx = ctx
	return core.CloudflareDNSReview{ID: strings.Repeat("a", 48)}, g.err
}
func (g *cfTransportProbe) ExecuteCloudflareDNS(ctx context.Context, p core.Principal, id, key, confirm string) (core.Job, error) {
	g.calls++
	g.last = id + ":" + key + ":" + confirm
	g.ctx = ctx
	return core.Job{ID: strings.Repeat("b", 48), Status: "running"}, g.err
}
func (g *cfTransportProbe) CloudflareDNSReceipt(p core.Principal, id, key string) (core.Job, error) {
	g.calls++
	g.last = id + ":" + key
	return core.Job{ID: strings.Repeat("b", 48), Status: "unknown"}, g.err
}
func (g *cfTransportProbe) ReadCurrentCloudflareDNS(ctx context.Context, p core.Principal, id string, c bool) (core.CloudflareDNSReadCurrent, error) {
	g.calls++
	g.last = id
	return core.CloudflareDNSReadCurrent{JobID: id, HistoricalOutcome: "unknown", OperationStatus: "unknown"}, g.err
}
func cfRequest(path, body string) *http.Request {
	r := httptest.NewRequest("POST", "/api/ddns/cloudflare/"+path, strings.NewReader(body))
	r.Header.Set("Origin", "http://127.0.0.1:16666")
	r.Header.Set("Content-Type", "application/json")
	return r
}
func cfDo(g *cfTransportProbe, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	serveCloudflareDNS(w, r, core.Principal{}, "http://127.0.0.1:16666", g)
	return w
}
func TestCloudflareHTTPTransportEnvelopes(t *testing.T) {
	id := strings.Repeat("a", 48)
	for _, v := range []struct {
		path, body string
		status     int
		needle     string
	}{{"preview", `{"name":"home","readConsent":true}`, 200, `"id"`}, {"execute", `{"planId":"` + id + `","key":"k-test","confirm":"` + id + `"}`, 202, `"job"`}, {"receipt", `{"planId":"` + id + `","key":"k-test"}`, 200, `"job"`}, {"read-current", `{"jobId":"` + id + `","readConsent":true}`, 200, `"historicalOutcome":"unknown"`}} {
		t.Run(v.path, func(t *testing.T) {
			g := &cfTransportProbe{}
			r := cfRequest(v.path, v.body)
			w := cfDo(g, r)
			if w.Code != v.status || g.calls != 1 || !strings.Contains(w.Body.String(), v.needle) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("contract", w.Code, g.calls, w.Body.String())
			}
			if v.path == "execute" && g.ctx != r.Context() {
				t.Fatal("execute must retain original admission context")
			}
		})
	}
	g := &cfTransportProbe{}
	r := cfRequest("descriptor", "")
	r.Method = "GET"
	w := cfDo(g, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"credentials":[]`) {
		t.Fatal("descriptor", w.Code)
	}
}

type cfForbiddenRead struct{ read bool }

func (b *cfForbiddenRead) Read(p []byte) (int, error) {
	b.read = true
	return 0, errors.New("must not read")
}
func (b *cfForbiddenRead) Close() error { return nil }
func TestCloudflareHTTPTransportOwnerBeforeBody(t *testing.T) {
	b := &cfForbiddenRead{}
	r := cfRequest("execute", "bad")
	r.Body = b
	g := &cfTransportProbe{owner: errors.New("forbidden")}
	w := cfDo(g, r)
	if w.Code != 403 || b.read || g.calls != 0 {
		t.Fatal("owner/body order", w.Code, b.read, g.calls)
	}
}
func TestCloudflareHTTPTransportClosedInputs(t *testing.T) {
	for _, body := range []string{`{"name":"home","readConsent":false}`, `{"name":"home"}`, `{"name":"home","readConsent":null}`, `{"name":"home","name":"other","readConsent":true}`, `{"name":"\ud800","readConsent":true}`, `{"name":"home","readConsent":true,"token":"never"}`, `{"Name":"home","readConsent":true}`, strings.Repeat(" ", 4097)} {
		g := &cfTransportProbe{}
		w := cfDo(g, cfRequest("preview", body))
		if w.Code != 400 || g.calls != 0 {
			t.Fatal("bad body", w.Code, g.calls)
		}
	}
	for _, edit := range []func(*http.Request){func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, func(r *http.Request) { r.Header.Set("Trailer", "X-Test") }, func(r *http.Request) { r.URL.RawQuery = "q=1" }, func(r *http.Request) { r.URL.RawPath = "/api/ddns/cloudflare/preview" }, func(r *http.Request) { r.URL.Scheme = "http"; r.URL.Host = "127.0.0.1:16666" }, func(r *http.Request) { r.Header.Add("Origin", "http://127.0.0.1:16666") }, func(r *http.Request) { r.Trailer = http.Header{"X-Test": []string{"value"}} }} {
		g := &cfTransportProbe{}
		r := cfRequest("preview", `{"name":"home","readConsent":true}`)
		edit(r)
		w := cfDo(g, r)
		if w.Code < 400 || g.calls != 0 {
			t.Fatal("invalid metadata dispatched")
		}
	}
}
func TestCloudflareHTTPTransportSafeErrors(t *testing.T) {
	for _, v := range []struct {
		err    string
		status int
		code   string
	}{{"outcome_unknown", 409, "outcome_unknown"}, {"cloudflare_dns_receipt_missing", 400, "cloudflare_dns_receipt_missing"}, {"cloudflare_dns_unavailable", 503, "cloudflare_dns_unavailable"}, {"PRIVATE-provider-token", 503, "cloudflare_dns_unavailable"}} {
		g := &cfTransportProbe{err: errors.New(v.err)}
		r := cfRequest("descriptor", "")
		r.Method = "GET"
		w := cfDo(g, r)
		b, _ := io.ReadAll(w.Result().Body)
		if w.Code != v.status || strings.TrimSpace(string(b)) != `{"code":"`+v.code+`"}` {
			t.Fatal("unsafe/unmapped error", w.Code)
		}
	}
}

func TestCloudflareHTTPTransportPublicRoute(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	w := localAIRequest(s, "GET", "/api/ddns/cloudflare/descriptor", "", cookie)
	// Exact0e9 actual core replaces the historical f0bd failclosed descriptor.
	// Default remains uninstalled; positive installation is verified separately.
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) {
		t.Fatal("route not bound to core", w.Code)
	}
	w = localAIRequest(s, "POST", "/api/ddns/cloudflare/execute", "bad-json", nil)
	if w.Code != 401 {
		t.Fatal("unauthenticated body processed", w.Code)
	}
}

func TestCloudflareHTTPTransportInstalledDescriptorAndACL(t *testing.T) {
	s := credentialServer(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(dir, "private.json")
	secret := "synthetic-cloudflare-token-never-sent"
	raw := `{"version":"cloudflare-token-v1","credentials":[{"ref":"home","zoneId":"` + strings.Repeat("a", 32) + `","token":"` + secret + `"}]}`
	if e := os.WriteFile(input, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	credentials, e := core.LoadCloudflareDNSCredentials(input)
	if e != nil {
		t.Fatal("private fixture rejected")
	}
	defer func() { s.gateway.Close(); credentials.Close() }()
	if e = s.gateway.ConfigureCloudflareDNS(credentials); e != nil {
		t.Fatal("sealed installation rejected")
	}
	w := localAIRequest(s, "GET", "/api/ddns/cloudflare/descriptor", "", cookie)
	var cap core.CloudflareDNSCapability
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cap) != nil || !cap.Available || cap.Provider != "cloudflare-v1" || len(cap.Credentials) != 1 || cap.Credentials[0].Ref != "home" || cap.MaxConcurrent != 2 {
		t.Fatal("actual descriptor mismatch", w.Code)
	}
	if strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), input) {
		t.Fatal("private input leaked")
	}
	for _, path := range []string{"preview", "read-current"} {
		body := `{"name":"home","readConsent":false}`
		if path == "read-current" {
			body = `{"jobId":"` + strings.Repeat("a", 48) + `","readConsent":false}`
		}
		w = localAIRequest(s, "POST", "/api/ddns/cloudflare/"+path, body, cookie)
		if w.Code != 400 {
			t.Fatal("no consent dispatched", w.Code)
		}
	}
	reader := namedProfileLogin(t, s, "fixture-reader")
	b := &cfForbiddenRead{}
	r := cfRequest("execute", "bad")
	r.Host = "127.0.0.1:16666"
	r.AddCookie(reader)
	r.Body = b
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 || b.read {
		t.Fatal("real reader reached body", w.Code)
	}
	boot := setup(t)
	bootcookie := login(t, boot)
	w = localAIRequest(boot, "GET", "/api/ddns/cloudflare/descriptor", "", bootcookie)
	if w.Code != 403 {
		t.Fatal("bootstrap admitted", w.Code)
	}
}

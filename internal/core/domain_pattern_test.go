package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestWildcardPatternBoundaryAndConcreteIdentity(t *testing.T) {
	for raw, want := range map[string]string{"*.EXAMPLE.TEST.": "*.example.test", "*.例.TEST.": "*.xn--fsq.test", "api.例.test": "api.xn--fsq.test"} {
		got, e := canonicalBusinessPattern(raw)
		if e != nil || got != want {
			t.Fatal(raw, got, e)
		}
	}
	for _, raw := range []string{"*", "*.test", "*.co.uk", "*.github.io", "*.*.example.test", "a*.example.test", "api.*.example.test", "*.localhost", "*.a.localhost", "*.127.1", "*.0x7f.1", "*.example.test..", "*.ａ.test"} {
		if got, e := canonicalBusinessPattern(raw); e == nil {
			t.Fatal("unsafe wildcard", raw, got)
		}
	}
	for _, host := range []string{"foo.example.test", "FOO.EXAMPLE.TEST.", "xn--fsq.example.test"} {
		if domainPatternRank(host, "*.example.test") != 1 {
			t.Fatal("single label not matched", host)
		}
	}
	for _, host := range []string{"example.test", "a.b.example.test", "*.example.test", "例.example.test", "foo.example.test..", "evil.test", "127.1"} {
		if domainPatternRank(host, "*.example.test") != 0 {
			t.Fatal("scope escaped", host)
		}
	}
	if domainPatternRank("API.EXAMPLE.TEST.", "api.example.test") != 2 || wireDomainEqual("foo.example.test", "*.example.test") {
		t.Fatal("pattern mistaken for concrete identity")
	}
	if authorityPatternRank("foo.example.test:18080", "*.example.test:18080") != 1 || authorityPatternRank("foo.example.test:018080", "*.example.test:18080") != 0 {
		t.Fatal("port scope")
	}
	value, ok := concreteMatchedAuthority("FOO.EXAMPLE.TEST.:18080", "*.example.test:18080")
	if !ok || value != "foo.example.test:18080" {
		t.Fatal(value, ok)
	}
}

func wildcardGateway(t *testing.T) (*Gateway, Principal, Spec, Spec, [][]byte, FrontendTLSDraft) {
	t.Helper()
	g, p, _ := accessGateway(t)
	listen := freeAddress(t)
	_, port, _ := net.SplitHostPort(listen)
	ws := websocketFixture(t)
	t.Cleanup(ws.Close)
	makeTarget := func(tag string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				ws.Config.Handler.ServeHTTP(w, r)
				return
			}
			io.WriteString(w, tag+"|"+r.Host+"|"+r.Header.Get("X-Forwarded-Host"))
		}))
		t.Cleanup(s.Close)
		return strings.TrimPrefix(s.URL, "http://")
	}
	wild := Spec{Name: "wild", Kind: "http", Listen: listen, Target: makeTarget("wild"), HTTPHost: "*.例.TEST.:" + port, HTTPPreserveHost: true, HTTPForwardHeaders: "socket-v1", WebSocket: true, WebSocketMaxSeconds: 30, Enabled: false}
	exact := Spec{Name: "exact", Kind: "http", Listen: listen, Target: makeTarget("exact"), HTTPHost: "API.例.TEST.:" + port, HTTPPathPrefix: "/admin", HTTPPreserveHost: true, Enabled: false}
	for _, s := range []Spec{wild, exact} {
		plan, e := g.Preview(p, s)
		if e != nil {
			t.Fatal(e)
		}
		if j, e := g.Execute(p, plan.ID, "save-"+s.Name); e != nil || j.Status != "succeeded" {
			t.Fatal(j, e)
		}
		if s.Name == "wild" {
			wild = plan.After
		} else {
			exact = plan.After
		}
	}
	cert1, key1 := frontendNamedMaterial(t, "*.xn--fsq.test")
	cert2, key2 := frontendNamedMaterialLifetime(t, "*.xn--fsq.test", time.Hour, "api.xn--fsq.test")
	for i, name := range []string{"a-wild-cert", "z-exact-cert"} {
		plan, e := g.PreviewPublicCertificate(p, name, string([][]byte{cert1, cert2}[i]), true)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(p, plan.ID, "public-"+name); e != nil {
			t.Fatal(e)
		}
	}
	state, _ := g.Snapshot(p)
	rows := []FrontendTLSCertificateDraft{}
	for i, name := range []string{"a-wild-cert", "z-exact-cert"} {
		m, e := g.StageFrontendTLSMaterial(p, name, state.Version, [][]byte{key1, key2}[i])
		if e != nil {
			t.Fatal(e)
		}
		rows = append(rows, FrontendTLSCertificateDraft{Certificate: name, MaterialID: m.ID, Hosts: []string{[]string{"*.例.TEST.", "API.例.TEST."}[i]}})
	}
	return g, p, wild, exact, [][]byte{cert1, cert2}, FrontendTLSDraft{Listen: listen, Enabled: true, Version: state.Version, Certificates: rows, HTTPHosts: []string{}, RedirectHosts: []string{"*.例.TEST.", "API.例.TEST."}}
}
func wildcardApply(t *testing.T, g *Gateway, p Principal, name string, enabled bool) Spec {
	t.Helper()
	state, _ := g.Snapshot(p)
	for _, s := range state.Services {
		if s.Name == name {
			s.Enabled = enabled
			plan, e := g.Preview(p, s)
			if e != nil {
				t.Fatal(e)
			}
			j, e := g.Execute(p, plan.ID, NewID())
			if e != nil || j.Status != "succeeded" {
				t.Fatal(j, e)
			}
			return plan.After
		}
	}
	t.Fatal("missing", name)
	return Spec{}
}
func wildcardTLS(t *testing.T, address, host, path, authority string, certs [][]byte) (int, string, string) {
	t.Helper()
	roots := x509.NewCertPool()
	for _, c := range certs {
		roots.AppendCertsFromPEM(c)
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", address)
	}}
	defer transport.CloseIdleConnections()
	request, _ := http.NewRequest("GET", "https://"+authority+path, nil)
	request.Host = authority
	response, e := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(request)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body), certificateHash(response.TLS.PeerCertificates[0].Raw)
}
func TestWildcardActualSNIExactPrecedenceConcreteUpgradeAndSchema(t *testing.T) {
	g, p, wild, exact, certs, d := wildcardGateway(t)
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	if len(plan.TLS.Hosts) != 2 || plan.TLS.Hosts[0] != "*.xn--fsq.test" {
		t.Fatal(plan.TLS.Hosts)
	}
	if _, e = g.ExecuteFrontendTLS(p, plan.ID, "wild-group"); e != nil {
		t.Fatal(e)
	}
	wild = wildcardApply(t, g, p, wild.Name, true)
	exact = wildcardApply(t, g, p, exact.Name, true)
	_, port, _ := net.SplitHostPort(wild.Listen)
	for _, tc := range []struct {
		host, path, want string
		index            int
	}{{"foo.xn--fsq.test", "/any", "wild", 0}, {"api.xn--fsq.test", "/admin/item", "exact", 1}} {
		status, body, fingerprint := wildcardTLS(t, wild.Listen, tc.host, tc.path, tc.host+":"+port, certs)
		parsed, _ := parsePublicCertificates(certs[tc.index])
		if status != 200 || !strings.HasPrefix(body, tc.want+"|"+tc.host+":"+port) || fingerprint != certificateHash(parsed[0].Raw) {
			t.Fatal(status, body, fingerprint)
		}
		status, h, _ := upgradeWire(t, wild.Listen, strings.ToUpper(tc.host)+".:"+port, "GET", tc.path+"?x=%2B+", "X-Forwarded-Host: evil.invalid\r\n", "")
		if status != 308 || h.Get("Location") != "https://"+tc.host+":"+port+tc.path+"?x=%2B+" {
			t.Fatal(status, h)
		}
	}
	if status, _, _ := wildcardTLS(t, wild.Listen, "api.xn--fsq.test", "/other", "api.xn--fsq.test:"+port, certs); status != 404 {
		t.Fatal("exact scope fell back on path miss", status)
	}
	if status, _, _ := wildcardTLS(t, wild.Listen, "foo.xn--fsq.test", "/admin", "bar.xn--fsq.test:"+port, certs); status != 421 {
		t.Fatal("wildcard weakened anti-fronting", status)
	}
	for _, host := range []string{"xn--fsq.test", "a.b.xn--fsq.test", "*.xn--fsq.test"} {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(certs[0])
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", wild.Listen, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
		if e == nil {
			c.Close()
			t.Fatal("out-of-scope SNI accepted", host)
		}
	}
	wildcardApply(t, g, p, exact.Name, false)
	if status, _, _ := wildcardTLS(t, wild.Listen, "api.xn--fsq.test", "/admin", "api.xn--fsq.test:"+port, certs); status != 503 {
		t.Fatal("stopped exact fell back", status)
	}
	state, _ := g.Snapshot(p)
	d.Version = state.Version
	d.HTTPHosts = []string{"*.例.test"}
	d.RedirectHosts = []string{}
	if plan, e = g.PreviewFrontendTLS(p, d); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFrontendTLS(p, plan.ID, "wild-plain-only"); e != nil {
		t.Fatal(e)
	}
	if status, _, body := upgradeWire(t, wild.Listen, "foo.xn--fsq.test:"+port, "GET", "/public", "", ""); status != 200 || !strings.Contains(body, "foo.xn--fsq.test:"+port) {
		t.Fatal(status, body)
	}
	wildcardApply(t, g, p, exact.Name, true)
	if status, _, _ := upgradeWire(t, wild.Listen, "api.xn--fsq.test:"+port, "GET", "/admin", "", ""); status != 426 {
		t.Fatal("exact inherited wildcard plaintext", status)
	}
	state, _ = g.Snapshot(p)
	if state.Schema != 8 {
		t.Fatal("no schema8", state.Schema)
	}
	account, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Wildcard synthetic owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, account.ID, "wild-profile"); e != nil {
		t.Fatal(e)
	}
	disk, e := load(g.path)
	if e != nil || disk.Schema != 8 {
		t.Fatal("account downgrade", disk.Schema, e)
	}
	old := clone(disk)
	old.Schema = 7
	if validFrontendTLSPolicies(old) {
		t.Fatal("old schema wildcard accepted")
	}
	data, _ := json.Marshal(old)
	if inspectRecoveryState(data).Format != "invalid" {
		t.Fatal("old wildcard recovery accepted")
	}
	path := g.path
	g.Close()
	opened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer opened.Close()
	fresh, e := opened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "wild-restart")
	if e != nil {
		t.Fatal(e)
	}
	view, e := opened.ReadFrontendTLS(fresh)
	if e != nil || view.Items[0].Status != "locked" {
		t.Fatal(view, e)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("private key persisted")
	}
}

func TestWildcardManagementNamespaceAndCertificateCoverage(t *testing.T) {
	g, p, _ := accessGateway(t)
	g.managementHost = "admin.example.test"
	s := businessHostSpec()
	s.HTTPHost = "*.EXAMPLE.TEST.:18080"
	s.Enabled = false
	if _, e := g.Preview(p, s); e == nil {
		t.Fatal("wildcard covers management namespace")
	}
	cert, _ := frontendNamedMaterial(t, "api.example.test")
	parsed, _ := parsePublicCertificates(cert)
	if certCoversPattern(parsed[0], "*.example.test") {
		t.Fatal("one SAN cannot cover wildcard scope")
	}
	cert, _ = frontendNamedMaterial(t, "*.example.test")
	parsed, _ = parsePublicCertificates(cert)
	if !certCoversPattern(parsed[0], "*.example.test") || !certCoversPattern(parsed[0], "api.example.test") || certCoversPattern(parsed[0], "*.api.example.test") {
		t.Fatal("certificate scope boundary")
	}
}

func TestWildcardRouteGenerationRevokesSelectedPendingAndAttachedLeases(t *testing.T) {
	h := &sharedHTTPListener{refs: map[*forward]bool{}}
	count := 0
	f := &forward{tunnels: map[*websocketTunnel]bool{}, server: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count++; w.WriteHeader(200) })}}
	wild := Spec{Name: "wild", Kind: "http", Listen: "127.0.0.1:18080", HTTPHost: "*.example.test:18080", Enabled: true}
	h.publish([]httpRoute{{spec: wild, forward: f}})
	stale := h.routes[0]
	ctx, done, ok := f.beginSharedRequest(context.Background())
	if !ok {
		t.Fatal("lease unavailable")
	}
	defer done()
	up, other := net.Pipe()
	defer up.Close()
	defer other.Close()
	attached := &websocketTunnel{owner: f, revision: f.revision, requestContext: ctx, lifetime: time.Hour}
	defer attached.Close()
	if !attached.attachUpstream(up) {
		t.Fatal("initial attach")
	}
	exact := wild
	exact.Name = "exact"
	exact.HTTPHost = "api.example.test:18080"
	exact.Enabled = false
	h.publish([]httpRoute{{spec: wild, forward: f}, {spec: exact}})
	if ctx.Err() == nil {
		t.Fatal("old selected request not canceled")
	}
	attached.mu.Lock()
	closed := attached.closed
	attached.mu.Unlock()
	if !closed {
		t.Fatal("old attached tunnel remains")
	}
	late := &websocketTunnel{owner: f, revision: f.revision, requestContext: ctx, lifetime: time.Hour}
	defer late.Close()
	candidate, peer := net.Pipe()
	defer candidate.Close()
	defer peer.Close()
	if late.attachUpstream(candidate) {
		t.Fatal("canceled old request captured new revision and resurrected")
	}
	r := httptest.NewRequest("GET", "http://api.example.test:18080/", nil)
	r.Host = "api.example.test:18080"
	r.RemoteAddr = "127.0.0.1:10000"
	w := httptest.NewRecorder()
	serveHTTPRuleInner(w, r, stale)
	if count != 0 || w.Code != 503 {
		t.Fatal("selected stale route forwarded", count, w.Code)
	}
	// An independent stop keeps the reservation; existing per-forward close owns it.
	stable := h.routeGeneration.Load()
	exact.Enabled = true
	h.publish([]httpRoute{{spec: wild, forward: f}, {spec: exact}})
	if h.routeGeneration.Load() != stable {
		t.Fatal("unchanged match scope invalidated unrelated siblings")
	}
}

func wildcardWSS(t *testing.T, s Spec, host string, public []byte) (net.Conn, *bufio.Reader) {
	t.Helper()
	_, port, _ := net.SplitHostPort(s.Listen)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(public)
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", s.Listen, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	authority := host + ":" + port
	fmt.Fprintf(c, "GET /echo HTTP/1.1\r\nHost: %s\r\nOrigin: https://%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", authority, authority, wsKey)
	reader := bufio.NewReader(c)
	response, e := http.ReadResponse(reader, nil)
	if e != nil || response.StatusCode != 101 {
		c.Close()
		t.Fatal(response, e)
	}
	c.SetDeadline(time.Time{})
	return c, reader
}
func wildcardEcho(t *testing.T, c net.Conn, r *bufio.Reader) {
	t.Helper()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{0x81, 0x84, 1, 2, 3, 4, 'p' ^ 1, 'i' ^ 2, 'n' ^ 3, 'g' ^ 4})
	header := make([]byte, 2)
	if _, e := io.ReadFull(r, header); e != nil || header[0] != 0x81 || header[1] > 125 {
		t.Fatal("WSS frame", header, e)
	}
	body := make([]byte, int(header[1]))
	if _, e := io.ReadFull(r, body); e != nil || string(body) != "echo:ping" {
		t.Fatal("WSS echo", body, e)
	}
	c.SetDeadline(time.Time{})
}
func TestWildcardActualWSSScopeRevocationAndListenerIsolation(t *testing.T) {
	g, p, wild, exact, certs, d := wildcardGateway(t)
	plan, e := g.PreviewFrontendTLS(p, d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFrontendTLS(p, plan.ID, "wild-wss-group"); e != nil {
		t.Fatal(e)
	}
	wild = wildcardApply(t, g, p, wild.Name, true)
	wildcardApply(t, g, p, exact.Name, true)
	held, reader := wildcardWSS(t, wild, "foo.xn--fsq.test", certs[0])
	defer held.Close()
	wildcardEcho(t, held, reader)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "isolated") }))
	defer target.Close()
	otherListen := freeAddress(t)
	_, otherPort, _ := net.SplitHostPort(otherListen)
	isolated := Spec{Name: "other-wild", Kind: "http", Listen: otherListen, Target: strings.TrimPrefix(target.URL, "http://"), HTTPHost: "*.other.test:" + otherPort, Enabled: true}
	otherPlan, e := g.Preview(p, isolated)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, otherPlan.ID, "other-wild"); e != nil {
		t.Fatal(e)
	}
	wildcardEcho(t, held, reader)
	if status, _, body := upgradeWire(t, otherListen, "foo.other.test:"+otherPort, "GET", "/", "", ""); status != 200 || body != "isolated" {
		t.Fatal(status, body)
	}
	_, port, _ := net.SplitHostPort(wild.Listen)
	narrow := wild
	narrow.Name = "narrow-foo"
	narrow.HTTPHost = "foo.xn--fsq.test:" + port
	narrow.HTTPPathPrefix = "/private"
	narrow.Enabled = false
	changed, e := g.Preview(p, narrow)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, changed.ID, "narrow-foo"); e != nil {
		t.Fatal(e)
	}
	mixedClosed(t, held, reader)
	if status, _, _ := wildcardTLS(t, wild.Listen, "foo.xn--fsq.test", "/echo", "foo.xn--fsq.test:"+port, certs); status != 404 {
		t.Fatal("exact path miss fell back", status)
	}
	if status, _, _ := wildcardTLS(t, wild.Listen, "foo.xn--fsq.test", "/private", "foo.xn--fsq.test:"+port, certs); status != 503 {
		t.Fatal("stopped exact fell back", status)
	}
	bar, barReader := wildcardWSS(t, wild, "bar.xn--fsq.test", certs[0])
	defer bar.Close()
	wildcardApply(t, g, p, exact.Name, false)
	wildcardEcho(t, bar, barReader)
	if status, _, body := upgradeWire(t, otherListen, "foo.other.test:"+otherPort, "GET", "/", "", ""); status != 200 || body != "isolated" {
		t.Fatal("other listener disturbed", status, body)
	}
}
func TestWildcardUnknownWritesCloseAndRestartDoesNotReplay(t *testing.T) {
	for _, after := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			t.Run(fmt.Sprintf("%d-%t", at, after), func(t *testing.T) {
				g, p, wild, _, _, d := wildcardGateway(t)
				plan, e := g.PreviewFrontendTLS(p, d)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.ExecuteFrontendTLS(p, plan.ID, "wild-initial"); e != nil {
					t.Fatal(e)
				}
				wildcardApply(t, g, p, wild.Name, true)
				state, _ := g.Snapshot(p)
				d.Version = state.Version
				d.RedirectHosts = []string{}
				plan, e = g.PreviewFrontendTLS(p, d)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				_, e = g.ExecuteFrontendTLS(p, plan.ID, "wild-unknown")
				code(t, e, "outcome_unknown")
				if c, e := net.DialTimeout("tcp", wild.Listen, 150*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("unknown wildcard remains")
				}
				path := g.path
				g.Close()
				opened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer opened.Close()
				if c, e := net.DialTimeout("tcp", wild.Listen, 150*time.Millisecond); e == nil {
					c.Close()
					t.Fatal("wildcard replay on restart")
				}
				disk, e := load(path)
				if e != nil || disk.Schema != 8 {
					t.Fatal("unknown schema downgrade", disk.Schema, e)
				}
			})
		}
	}
}

package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func staticOwnedTLS(t *testing.T) (*sharedHTTPListener, *http.Client, string) {
	t.Helper()
	cert, key := frontendSyntheticMaterial(t)
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		t.Fatal(e)
	}
	h, e := newSharedHTTPListener("127.0.0.1:0", make(chan struct{}, 16), &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(h.failed)
	h.frontendTLS.Store(returnFrontendFixture(t))
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("synthetic root")
	}
	_, port, _ := net.SplitHostPort(h.listener.Addr().String())
	authority := net.JoinHostPort("business.test", port)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "business.test"}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, h.listener.Addr().String())
	}}
	t.Cleanup(transport.CloseIdleConnections)
	jar, _ := cookiejar.New(nil)
	return h, &http.Client{Transport: transport, Jar: jar, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, authority
}
func TestStaticTLSActualBasicSessionAndRestartLock(t *testing.T) {
	for _, mode := range []string{"basic", "session"} {
		t.Run(mode, func(t *testing.T) {
			h, client, authority := staticOwnedTLS(t)
			b, _ := syntheticBusinessRuntime(t)
			s := Spec{Name: "site", Kind: "static", Listen: h.listener.Addr().String(), HTTPHost: authority, HTTPPathPrefix: "/site", HTTPStripPrefix: true, Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: mode, ExcludedPaths: []string{"/site/public"}}, StaticPolicy: &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "revalidate"}}
			b.binding.service = s.Name
			b.binding.policyDigest = digest(s)
			f := &forward{spec: s, kind: "static", shared: h, conns: map[net.Conn]bool{}}
			f.l = &httpRuleListener{group: h, owner: f}
			f.businessAuth.Store(b)
			f.server = f.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{"index.html": {data: []byte("PRIVATE SYNTHETIC SITE"), mime: "text/html", etag: `"site"`}, "public/file.txt": {data: []byte("PUBLIC"), mime: "text/plain"}}})
			h.refs[f] = true
			h.publish([]httpRoute{{spec: s, forward: f}})
			request := func(method, path string, auth bool, headers map[string]string) (*http.Response, string) {
				r, _ := http.NewRequest(method, "https://"+authority+path, nil)
				if auth && mode == "basic" {
					r.SetBasicAuth("visitor", "correct horse synthetic business password")
				}
				for key, value := range headers {
					r.Header.Set(key, value)
				}
				res, e := client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				body, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if res.Header.Get("Cache-Control") != "no-store" || !strings.Contains(res.Header.Get("Vary"), "Cookie") {
					t.Fatal("TLS response lost auth cache protection", res.Status, res.Header)
				}
				return res, string(body)
			}
			res, _ := request("GET", "/site/", false, nil)
			if res.StatusCode != 401 {
				t.Fatal("anonymous protected static", res.Status)
			}
			if mode == "session" {
				res, form := request("GET", "/site/.happy-auth/login", false, nil)
				if res.StatusCode != 200 {
					t.Fatal("session form", res.Status)
				}
				match := regexp.MustCompile(`name="csrf" value="([a-f0-9]+)"`).FindStringSubmatch(form)
				if len(match) != 2 {
					t.Fatal("challenge missing")
				}
				input := url.Values{"csrf": {match[1]}, "username": {"visitor"}, "password": {"correct horse synthetic business password"}}
				r, _ := http.NewRequest("POST", "https://"+authority+"/site/.happy-auth/login", strings.NewReader(input.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", "https://"+authority)
				res, e := client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				res.Body.Close()
				if res.StatusCode != 303 || res.Header.Get("Location") != "/site/" {
					t.Fatal("TLS session login", res.Status, res.Header)
				}
			}
			res, body := request("GET", "/site/", true, nil)
			if res.StatusCode != 200 || body != "PRIVATE SYNTHETIC SITE" {
				t.Fatal("authorized static", res.Status, body)
			}
			res, body = request("GET", "/site/", true, map[string]string{"Range": "bytes=0-6"})
			if res.StatusCode != 206 || body != "PRIVATE" {
				t.Fatal("authorized range", res.Status, body)
			}
			res, body = request("GET", "/site/", true, map[string]string{"If-None-Match": `"site"`})
			if res.StatusCode != 304 || body != "" {
				t.Fatal("authorized conditional", res.Status, body)
			}
			res, _ = request("GET", "/site?keep=1", true, nil)
			if res.StatusCode != 301 || res.Header.Get("Location") != "/site/?keep=1" {
				t.Fatal("public mount preserved", res.Status, res.Header)
			}
			b.close()
			f.businessAuth.Store(nil)
			res, _ = request("GET", "/site/public/file.txt", false, nil)
			if res.StatusCode != 503 {
				t.Fatal("missing RAM leaked exclusion", res.Status)
			}
		})
	}
}

func TestStaticTLSBasicParallelAssetsUseBoundedBackpressure(t *testing.T) {
	h, client, authority := staticOwnedTLS(t)
	b, _ := syntheticBusinessRuntime(t)
	s := Spec{Name: "parallel", Kind: "static", Listen: h.listener.Addr().String(), HTTPHost: authority, Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
	b.binding.service = s.Name
	b.binding.policyDigest = digest(s)
	f := &forward{spec: s, kind: "static", shared: h, conns: map[net.Conn]bool{}}
	f.l = &httpRuleListener{group: h, owner: f}
	f.businessAuth.Store(b)
	f.server = f.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{"index.html": {data: []byte("ASSET"), mime: "text/html"}}})
	h.refs[f] = true
	h.publish([]httpRoute{{spec: s, forward: f}})
	type result struct {
		status           int
		retry, challenge string
		err              error
	}
	results := make(chan result, 8)
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			<-start
			r, _ := http.NewRequest("GET", "https://"+authority+"/", nil)
			r.SetBasicAuth("visitor", "correct horse synthetic business password")
			res, e := client.Do(r)
			if e != nil {
				results <- result{err: e}
				return
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			results <- result{status: res.StatusCode, retry: res.Header.Get("Retry-After"), challenge: res.Header.Get("WWW-Authenticate")}
		}()
	}
	close(start)
	successes := 0
	for i := 0; i < 8; i++ {
		got := <-results
		if got.err != nil {
			t.Error(got.err)
			continue
		}
		if got.status == 200 {
			successes++
			continue
		}
		if (got.status != 503 && got.status != 429) || got.retry == "" || got.challenge != "" {
			t.Errorf("valid concurrent resource treated as bad credentials: %d retry=%q challenge=%q", got.status, got.retry, got.challenge)
		}
	}
	t.Logf("parallel valid assets: %d/8 successful", successes)
	if successes != 8 {
		t.Fatalf("healthy page resources must all succeed: got %d/8", successes)
	}
}

func TestStaticActualGatewayTLSManagementLogoutAndSecurityChange(t *testing.T) {
	g, p := credentialGateway(t)
	cert, key := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "static-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "static-cert-save"); e != nil {
		t.Fatal(e)
	}
	s := staticSpec(t, g, "gateway-tls")
	_, port, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = net.JoinHostPort("business.test", port)
	s.Enabled = false
	s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	s.StaticPolicy = &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "revalidate"}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "static-disabled-reserve"); e != nil {
		t.Fatal(e)
	}
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	material, e := g.StageFrontendTLSMaterial(p, "static-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	tlsPlan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "static-cert", MaterialID: material.ID, Enabled: true, Version: state.Version})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFrontendTLS(p, tlsPlan.ID, "static-tls-enable"); e != nil {
		t.Fatal(e)
	}
	state, e = g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range state.Services {
		if v.Name == s.Name {
			s = v
		}
	}
	s.Enabled = true
	stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	plan, e = g.PreviewBusinessAuth(p, s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	if job, e := g.Execute(p, plan.ID, "static-auth-enable"); e != nil || job.Status != "succeeded" {
		t.Fatal("auth enable", job, e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", s.Listen)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	fetch := func(want int) {
		r, _ := http.NewRequest("GET", "https://"+s.HTTPHost+"/", nil)
		r.SetBasicAuth("visitor", "correct horse synthetic business password")
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("gateway static auth", res.Status, res.Header)
		}
		if want == 200 && !strings.Contains(string(body), "Public fixture") {
			t.Fatal("snapshot missing")
		}
	}
	fetch(200)
	g.RevokeAccountSession(p)
	fetch(200)
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh-after-management-logout")
	if e != nil {
		t.Fatal(e)
	}
	change, e := g.PreviewAccountCredential(fresh, AccountDraft{Operation: "password", TargetID: fresh.Actor}, "synthetic persistent identity fixture", newSyntheticSecret)
	if e != nil {
		t.Fatal(e)
	}
	if job, e := g.ExecuteAccountChange(fresh, change.ID, "security-password-change"); e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	fetch(503)
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("reopen schema16", e)
	}
	defer reopened.Close()
	owner, e := reopened.AuthenticateIdentity("fixture-owner", newSyntheticSecret, "restarted-owner")
	if e != nil {
		t.Fatal(e)
	}
	state, e = reopened.PublicState(owner)
	if e != nil || state.Runtime[s.Name] != "business_auth_locked" {
		t.Fatal("restart not locked", state.Runtime, e)
	}
}

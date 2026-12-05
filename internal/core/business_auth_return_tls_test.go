package core

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const returnTLSSecret = "correct horse synthetic business password"
const returnTLSQuery = "z=2&z=1&q=a+b&q=a%20b&%74oken=PRIVATE_RETURN_QUERY&sig=%252f%2f%2F&empty="
const returnTLSAsset = "PRIVATE DEEP RETURN ASSET"

type returnWireObservation struct {
	Method, Path, Query, Origin, Referer, Cookie, Authorization string
	Member                                                      int
}
type returnWireRecorder struct {
	mu      sync.Mutex
	records []returnWireObservation
}

func (o *returnWireRecorder) add(r *http.Request, member int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.records = append(o.records, returnWireObservation{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Origin"), r.Header.Get("Referer"), r.Header.Get("Cookie"), r.Header.Get("Authorization"), member})
}
func (o *returnWireRecorder) all() []returnWireObservation {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]returnWireObservation(nil), o.records...)
}
func returnTLSUpstream(t *testing.T, o *returnWireRecorder, member int) string {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" && r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		o.add(r, member)
		if r.URL.Path == "/disconnect" {
			c, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				c.Close()
			}
			return
		}
		w.Header().Add("Vary", "Origin, Accept-Language")
		io.WriteString(w, returnTLSAsset)
	}))
	t.Cleanup(up.Close)
	return strings.TrimPrefix(up.URL, "http://")
}
func returnTrustedClient(t *testing.T, cert []byte, listen string) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("synthetic root")
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", listen)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	return &http.Client{Transport: tr, Jar: jar, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type visitorReturnTLSFixture struct {
	h                 *sharedHTTPListener
	f                 *forward
	b                 *businessAuthRuntime
	s                 Spec
	client            *http.Client
	upstream, ingress returnWireRecorder
}

// This fixture uses one actual staged/activated provider lease for both the TLS
// socket certificate and installFrontendRuntime. It is not a Gateway commit or
// browser trust test, and has no nil-provider or certificate-verification bypass.
func newVisitorReturnTLSFixture(t *testing.T, kind, mount string, strip bool) *visitorReturnTLSFixture {
	t.Helper()
	cert, key := frontendSyntheticMaterial(t)
	provider, e := newFrontendTLSProvider()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(provider.close)
	policy := frontendTLSPolicy{MaterialOwner: "return-wire", Certificate: "return-wire-cert", MaterialRevision: 1}
	material, e := provider.stage(policy.materialBinding(), cert, key, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	policy.MaterialID = material.ID
	if e = provider.activate(material.ID, policy.materialBinding(), time.Now()); e != nil {
		t.Fatal(e)
	}
	lease, e := provider.acquire(material.ID, policy.materialBinding(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(lease.close)
	h, e := newSharedHTTPListener("127.0.0.1:0", make(chan struct{}, 16), &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{lease.certificate}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(h.failed)
	runtime := &frontendTLSRuntime{policy: policy, provider: provider, expires: material.Expires}
	if !h.installFrontendRuntime(runtime) || h.frontendTLS.Load() != runtime || !runtime.live(time.Now()) {
		t.Fatal("live provider installation missing")
	}
	v := &visitorReturnTLSFixture{h: h}
	v.client = returnTrustedClient(t, cert, h.listener.Addr().String())
	_, port, _ := net.SplitHostPort(h.listener.Addr().String())
	s := Spec{Name: "return-wire", Kind: "http", Listen: h.listener.Addr().String(), HTTPHost: net.JoinHostPort("business.test", port), HTTPPathPrefix: mount, HTTPStripPrefix: strip, Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
	if kind == "static" {
		s.Kind = "static"
		s.StaticPolicy = &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "revalidate"}
	} else {
		s.Target = returnTLSUpstream(t, &v.upstream, 1)
		if kind == "pool" {
			s.BackendPool = &BackendPoolPolicy{Mode: "round-robin", HealthPath: "/health", IntervalSeconds: 60, TimeoutMillis: 1000, Targets: []BackendTarget{{Target: returnTLSUpstream(t, &v.upstream, 2)}}}
		}
	}
	b, _ := syntheticBusinessRuntime(t)
	b.binding.service, b.binding.policyDigest = s.Name, digest(s)
	f := &forward{spec: s, kind: s.Kind, target: s.Target, shared: h, conns: map[net.Conn]bool{}}
	f.l = &httpRuleListener{group: h, owner: f}
	f.businessAuth.Store(b)
	if kind == "static" {
		f.server = f.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{"deep/report.txt": {data: []byte(returnTLSAsset), mime: "text/plain", etag: `"return"`}, "deep/a b?c": {data: []byte(returnTLSAsset), mime: "text/plain"}, "index.html": {data: []byte("SAFE ROOT"), mime: "text/html"}}})
	} else {
		f.server, e = f.httpServer()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(f.transport.CloseIdleConnections)
		if f.backendPool != nil {
			f.backendPool.start()
			t.Cleanup(f.backendPool.close)
			waitPoolCode(t, f, 0, "healthy")
			waitPoolCode(t, f, 1, "healthy")
		}
	}
	h.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { v.ingress.add(r, 0); h.ServeHTTP(w, r) })
	h.refs[f] = true
	h.publish([]httpRoute{{spec: s, forward: f}})
	v.f, v.b, v.s = f, b, s
	return v
}
func (v *visitorReturnTLSFixture) call(t *testing.T, method, path string, form url.Values, headers http.Header) (*http.Response, string) {
	t.Helper()
	return visitorTLSCall(t, v.client, v.s.HTTPHost, method, path, form, headers)
}

// Parse the actual reviewed HTML controls, including opaque ri. Do not construct
// a synthetic CSRF/ri proof and call that a native-form journey.
func returnNativeForm(t *testing.T, body, kind, id string) (string, url.Values) {
	t.Helper()
	values := url.Values{}
	action := ""
	found := false
	state := false
	for _, n := range parseAuthPage(t, body) {
		if n.Data == "html" && authAttr(n, "data-kind") == kind {
			state = true
		}
		if n.Data != "form" || authAttr(n, "id") != id {
			continue
		}
		if found || authAttr(n, "method") != "post" {
			t.Fatal("ambiguous native form")
		}
		found = true
		action = authAttr(n, "action")
		for _, c := range descendants(n) {
			if c.Data == "input" {
				name := authAttr(c, "name")
				if name != "" {
					values.Add(name, authAttr(c, "value"))
				}
			}
		}
	}
	u, e := url.Parse(action)
	if !state || !found || e != nil || u.IsAbs() || u.Host != "" || len(values["csrf"]) != 1 || len(values.Get("csrf")) != 48 {
		t.Fatal("missing native form", kind, id)
	}
	for k := range u.Query() {
		if k != "lang" && k != "theme" {
			t.Fatal("unsafe POST action", k)
		}
	}
	if values.Get("username") != "" || values.Get("password") != "" {
		t.Fatal("credentials populated in HTML")
	}
	return action, values
}
func returnIntentLink(t *testing.T, body string) (string, string) {
	t.Helper()
	link := visitorTLSRetry(t, body)
	u, e := url.Parse(link)
	if e != nil || u.IsAbs() || u.Host != "" || len(u.Query()["ri"]) != 1 || len(u.Query().Get("ri")) != 48 {
		t.Fatal("opaque return link missing")
	}
	return link, u.Query().Get("ri")
}
func returnNoDisclosure(t *testing.T, res *http.Response, body string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && (strings.Contains(body, s) || strings.Contains(res.Header.Get("Location"), s)) {
			t.Fatal("target or credential disclosed in auth response")
		}
	}
}
func returnProofFields(form url.Values) {
	form.Set("username", "visitor")
	form.Set("password", returnTLSSecret)
}

// A fallback to the mount, query reconstruction, early upstream dispatch, lost
// native hidden ri, or transparent pool replay breaks this six-case regression.
func TestBusinessAuthReturnTLSJourney(t *testing.T) {
	for _, kind := range []string{"static", "single", "pool"} {
		for _, route := range []struct {
			name, mount, external string
			strip                 bool
		}{{"root", "/", "/deep/report.txt", false}, {"mounted-strip", "/site", "/site/deep/report.txt", true}} {
			t.Run(kind+"/"+route.name, func(t *testing.T) {
				v := newVisitorReturnTLSFixture(t, kind, route.mount, route.strip)
				target := route.external + "?" + returnTLSQuery
				res, body := v.call(t, "GET", target, nil, nil)
				visitorTLSStatus(t, res, body, 401, "required")
				returnNoDisclosure(t, res, body, returnTLSQuery, "PRIVATE_RETURN_QUERY", returnTLSAsset)
				link, ri := returnIntentLink(t, body)
				k := sha256.Sum256([]byte(ri))
				v.b.mu.Lock()
				expiry := v.b.returns[k].expires
				v.b.mu.Unlock()
				res, body = v.call(t, "GET", link, nil, nil)
				visitorTLSStatus(t, res, body, 200, "login")
				action, form := returnNativeForm(t, body, "login", "auth-form")
				if form.Get("ri") != ri {
					t.Fatal("native form lost ri")
				}
				first := form.Get("csrf")
				returnProofFields(form)
				form.Set("password", "WRONG_SYNTHETIC_PASSWORD")
				headers := http.Header{"Referer": {"https://" + v.s.HTTPHost + "/"}}
				res, body = v.call(t, "POST", action, form, headers)
				visitorTLSStatus(t, res, body, 401, "credentials")
				returnNoDisclosure(t, res, body, "WRONG_SYNTHETIC_PASSWORD", returnTLSQuery, "PRIVATE_RETURN_QUERY")
				fresh, same := returnIntentLink(t, body)
				if same != ri {
					t.Fatal("wrong password changed return intent")
				}
				res, body = v.call(t, "GET", fresh, nil, nil)
				visitorTLSStatus(t, res, body, 200, "login")
				action, form = returnNativeForm(t, body, "login", "auth-form")
				if form.Get("ri") != ri || form.Get("csrf") == first {
					t.Fatal("fresh proof/intent contract")
				}
				v.b.mu.Lock()
				unchanged := v.b.returns[k].expires == expiry
				v.b.mu.Unlock()
				if !unchanged {
					t.Fatal("GET renewed original intent")
				}
				returnProofFields(form)
				res, body = v.call(t, "POST", action, form, headers)
				visitorTLSStatus(t, res, body, 303, "")
				visitorTLSCookie(t, res, route.mount, false)
				if res.Header.Get("Location") != target || body != "" || res.Header.Get("Referrer-Policy") != "no-referrer" || len(v.upstream.all()) != 0 {
					t.Fatal("return commit dispatched or rewrote target")
				}
				res, body = v.call(t, "GET", res.Header.Get("Location"), nil, nil)
				visitorTLSStatus(t, res, body, 200, "")
				if body != returnTLSAsset {
					t.Fatal("deep asset not reached")
				}
				if kind != "static" {
					obs := v.upstream.all()
					if len(obs) != 1 || obs[0].Method != "GET" || obs[0].Path != "/deep/report.txt" || obs[0].Query != returnTLSQuery || obs[0].Cookie != "" || obs[0].Authorization != "" {
						t.Fatalf("upstream dispatch=%+v", obs)
					}
				}
				ingress := v.ingress.all()
				last := ingress[len(ingress)-1]
				if last.Method != "GET" || last.Path != route.external || last.Query != returnTLSQuery {
					t.Fatal("final wire GET changed", last)
				}
				for _, o := range ingress {
					if o.Method == "POST" && (o.Origin != "https://"+v.s.HTTPHost || o.Referer != "https://"+v.s.HTTPHost+"/") {
						t.Fatal("wire form origin/referer", o)
					}
				}
				before := len(v.upstream.all())
				res, body = v.call(t, "POST", action, form, headers)
				visitorTLSStatus(t, res, body, 403, "forbidden")
				if res.Header.Get("Location") != "" || len(v.upstream.all()) != before {
					t.Fatal("replayed form dispatched")
				}
				t.Logf("trusted TLS %s: 401 -> 200 -> wrong 401 -> fresh 200 -> 303 -> GET 200; final path=%s rawQuery=%s; business dispatch=1", kind, route.external, returnTLSQuery)
			})
		}
	}
}

func TestBusinessAuthReturnTLSWirePrivacy(t *testing.T) {
	t.Run("head-pipeline", func(t *testing.T) {
		v := newVisitorReturnTLSFixture(t, "single", "/site", true)
		tr := v.client.Transport.(*http.Transport)
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", v.s.Listen, tr.TLSClientConfig.Clone())
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		for _, path := range []string{"/site/deep/report.txt?token=PRIVATE_RETURN_QUERY", "/site/.happy-auth/login", "/site/.happy-auth/login?ri=" + strings.Repeat("a", 48)} {
			fmt.Fprintf(c, "HEAD %s HTTP/1.1\r\nHost: %s\r\nAccept: text/html\r\n\r\n", path, v.s.HTTPHost)
		}
		fmt.Fprintf(c, "GET /site/deep/report.txt HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\nConnection: close\r\n\r\n", v.s.HTTPHost)
		br := bufio.NewReader(c)
		for i, want := range []int{401, 405, 405, 401} {
			method := "HEAD"
			if i == 3 {
				method = "GET"
			}
			res, e := http.ReadResponse(br, &http.Request{Method: method})
			if e != nil {
				t.Fatal("HEAD corrupted next response", e)
			}
			body, e := io.ReadAll(res.Body)
			res.Body.Close()
			if e != nil || res.StatusCode != want || i < 3 && len(body) != 0 || len(res.Cookies()) != 0 {
				t.Fatal("HEAD/body/status", i, res.StatusCode, string(body), e)
			}
			if res.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("HEAD cache")
			}
			requireAuthVary(t, res.Header, "Authorization", "Cookie")
		}
		v.b.mu.Lock()
		defer v.b.mu.Unlock()
		if len(v.b.returns)+len(v.b.challenges)+len(v.b.sessions) != 0 || len(v.upstream.all()) != 0 {
			t.Fatal("HEAD allocated state or dispatched")
		}
	})
	t.Run("invalid-query-no-stripped-replay", func(t *testing.T) {
		for _, query := range []string{"bad=%zz", "a=1;b=2", "x=%00", "x=" + strings.Repeat("a", 1023)} {
			t.Run(fmt.Sprint(len(query), "-", query[:3]), func(t *testing.T) {
				v := newVisitorReturnTLSFixture(t, "single", "/site", true)
				res, body := v.call(t, "GET", "/site/deep/report.txt?"+query, nil, nil)
				visitorTLSStatus(t, res, body, 401, "required")
				link := visitorTLSRetry(t, body)
				u, _ := url.Parse(link)
				if u.Query().Get("ri") != "" {
					t.Fatal("unavailable query got intent")
				}
				res, body = v.call(t, "GET", link, nil, nil)
				visitorTLSStatus(t, res, body, 200, "login")
				action, form := returnNativeForm(t, body, "login", "auth-form")
				if form.Get("ri") != "" {
					t.Fatal("fallback preserved partial target")
				}
				returnProofFields(form)
				res, body = v.call(t, "POST", action, form, nil)
				visitorTLSStatus(t, res, body, 303, "")
				if res.Header.Get("Location") != "/site/" {
					t.Fatal("unavailable original target continued")
				}
				res, body = v.call(t, "GET", res.Header.Get("Location"), nil, nil)
				visitorTLSStatus(t, res, body, 200, "")
				obs := v.upstream.all()
				if len(obs) != 1 || obs[0].Path != "/" || obs[0].Query != "" {
					t.Fatal("stripped-query old path dispatched", obs)
				}
			})
		}
	})
	t.Run("escaped-static-path", func(t *testing.T) {
		v := newVisitorReturnTLSFixture(t, "static", "/site", true)
		target := "/site/deep/a%20b%3fc?" + returnTLSQuery
		res, body := v.call(t, "GET", target, nil, nil)
		visitorTLSStatus(t, res, body, 401, "required")
		returnNoDisclosure(t, res, body, "a%20b", "PRIVATE_RETURN_QUERY")
		link, _ := returnIntentLink(t, body)
		res, body = v.call(t, "GET", link, nil, nil)
		visitorTLSStatus(t, res, body, 200, "login")
		action, form := returnNativeForm(t, body, "login", "auth-form")
		returnProofFields(form)
		res, body = v.call(t, "POST", action, form, nil)
		visitorTLSStatus(t, res, body, 303, "")
		if res.Header.Get("Location") != target {
			t.Fatal("escaped path normalized")
		}
		res, body = v.call(t, "GET", target, nil, nil)
		visitorTLSStatus(t, res, body, 200, "")
		if body != returnTLSAsset {
			t.Fatal("escaped static asset missing")
		}
	})
}

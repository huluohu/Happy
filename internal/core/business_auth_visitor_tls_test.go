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
	"sync/atomic"
	"testing"
	"time"
)

// These are real shared-listener/handler requests. staticOwnedTLS supplies only
// the synthetic certificate as a root and verifies business.test, never bypassing
// certificate validation or changing machine/browser trust.
type visitorTLSFixture struct {
	h         *sharedHTTPListener
	client    *http.Client
	authority string
	b         *businessAuthRuntime
	s         Spec
	f         *forward
	hits      atomic.Int32
	paths     chan string
}

func newVisitorTLSFixture(t *testing.T, kind, mount string, strip bool) *visitorTLSFixture {
	t.Helper()
	h, client, authority := staticOwnedTLS(t)
	v := &visitorTLSFixture{h: h, client: client, authority: authority, paths: make(chan string, 64)}
	b, _ := syntheticBusinessRuntime(t)
	s := Spec{Name: "visitor", Kind: kind, Listen: h.listener.Addr().String(), HTTPHost: authority, HTTPPathPrefix: mount, HTTPStripPrefix: strip, Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
	public := businessMount(s) + "public/file.txt"
	s.HTTPAuth.ExcludedPaths = []string{strings.TrimSuffix(public, "/file.txt")}
	if kind == "http" {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v.hits.Add(1)
			v.paths <- r.URL.Path
			if r.Header.Get("Authorization") != "" || strings.Contains(r.Header.Get("Cookie"), "__Secure-happy-business-") || strings.Contains(r.Header.Get("Cookie"), ManagementCookieName) {
				t.Error("authentication credential reached upstream")
			}
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.Header().Add("Vary", "Origin, Accept-Language")
			w.Header().Add("Vary", "origin, cookie")
			_, _ = io.WriteString(w, "PRIVATE SYNTHETIC SITE")
		}))
		t.Cleanup(up.Close)
		s.Target = strings.TrimPrefix(up.URL, "http://")
	} else {
		s.StaticPolicy = &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "revalidate"}
	}
	b.binding.service, b.binding.policyDigest = s.Name, digest(s)
	f := &forward{spec: s, kind: kind, target: s.Target, shared: h, conns: map[net.Conn]bool{}}
	f.l = &httpRuleListener{group: h, owner: f}
	f.businessAuth.Store(b)
	if kind == "http" {
		var e error
		f.server, e = f.httpServer()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(f.transport.CloseIdleConnections)
	} else {
		prefix := ""
		if !strip {
			prefix = strings.TrimPrefix(businessMount(s), "/")
		}
		f.server = f.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{
			prefix + "private.txt":     {data: []byte("PRIVATE SYNTHETIC SITE"), mime: "text/plain", etag: `"visitor"`},
			prefix + "public/file.txt": {data: []byte("PUBLIC"), mime: "text/plain"},
		}})
	}
	h.refs[f] = true
	h.publish([]httpRoute{{spec: s, forward: f}})
	v.b, v.s, v.f = b, s, f
	return v
}

func visitorTLSCall(t *testing.T, client *http.Client, authority, method, path string, values url.Values, headers http.Header) (*http.Response, string) {
	t.Helper()
	var input io.Reader
	if values != nil {
		input = strings.NewReader(values.Encode())
	}
	r, e := http.NewRequest(method, "https://"+authority+path, input)
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Accept", "text/html")
	if values != nil {
		r.Header.Set("Origin", "https://"+authority)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, values := range headers {
		r.Header[k] = values
	}
	res, e := client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil {
		t.Fatal(e)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("lost no-store: %s %s %d", method, path, res.StatusCode)
	}
	requireAuthVary(t, res.Header, "Authorization", "Cookie")
	return res, string(body)
}

func (v *visitorTLSFixture) call(t *testing.T, method, path string, values url.Values, headers http.Header) (*http.Response, string) {
	t.Helper()
	return visitorTLSCall(t, v.client, v.authority, method, path, values, headers)
}

func visitorTLSForm(t *testing.T, body, kind string) (string, url.Values) {
	t.Helper()
	found, state := false, false
	var action string
	values := url.Values{}
	for _, n := range parseAuthPage(t, body) {
		if n.Data == "html" && authAttr(n, "data-kind") == kind {
			state = true
		}
		if n.Data != "form" || authAttr(n, "id") != "auth-form" {
			continue
		}
		if found || authAttr(n, "method") != "post" {
			t.Fatal("ambiguous or non-POST auth form")
		}
		found, action = true, authAttr(n, "action")
		for _, child := range descendants(n) {
			if child.Data == "input" && authAttr(child, "name") == "csrf" {
				values.Add("csrf", authAttr(child, "value"))
			}
		}
	}
	u, e := url.Parse(action)
	if !found || !state || e != nil || u.IsAbs() || u.Host != "" || len(values["csrf"]) != 1 || len(values.Get("csrf")) != 48 {
		t.Fatal("missing bounded native form", kind)
	}
	for key := range u.Query() {
		if key != "lang" && key != "theme" {
			t.Fatal("unexpected auth action data", key)
		}
	}
	return action, values
}

func visitorTLSRetry(t *testing.T, body string) string {
	t.Helper()
	for _, n := range parseAuthPage(t, body) {
		if n.Data == "a" && authAttr(n, "id") == "auth-retry" {
			return authAttr(n, "href")
		}
	}
	t.Fatal("missing explicit fresh-form link")
	return ""
}

func visitorTLSStatus(t *testing.T, res *http.Response, body string, status int, kind string) {
	t.Helper()
	if res.StatusCode != status {
		t.Fatalf("status=%d want=%d body=%s", res.StatusCode, status, body)
	}
	if kind != "" && !strings.Contains(body, `data-kind="`+kind+`"`) {
		t.Fatal("wrong page kind", kind)
	}
	if kind != "" {
		if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html;") {
			t.Fatal("missing HTML type")
		}
		requireAuthVary(t, res.Header, "Accept-Language")
		if res.Header.Get("Content-Security-Policy") == "" {
			t.Fatal("missing CSP")
		}
		policy := "no-referrer"
		if kind == "login" || kind == "session" {
			policy = "strict-origin"
		}
		if res.Header.Get("Referrer-Policy") != policy {
			t.Fatal("native-form referrer policy", kind)
		}
	}
}

func visitorTLSCookie(t *testing.T, res *http.Response, mount string, deleting bool) *http.Cookie {
	t.Helper()
	cookies := res.Cookies()
	if len(cookies) != 1 {
		t.Fatal("expected one business cookie")
	}
	c := cookies[0]
	if !strings.HasPrefix(c.Name, "__Secure-happy-business-") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" || c.Path != mount {
		t.Fatal("cookie scope/attributes changed")
	}
	if deleting && (c.Value != "" || c.MaxAge != -1) || !deleting && (len(c.Value) != 48 || c.MaxAge != 1800) {
		t.Fatal("cookie lifetime changed")
	}
	return c
}

func (v *visitorTLSFixture) login(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	res, body := v.call(t, "GET", path, nil, nil)
	visitorTLSStatus(t, res, body, 200, "login")
	action, form := visitorTLSForm(t, body, "login")
	form.Set("username", "visitor")
	form.Set("password", "correct horse synthetic business password")
	res, body = v.call(t, "POST", action, form, nil)
	visitorTLSStatus(t, res, body, 303, "")
	if res.Header.Get("Location") != businessMount(v.s) {
		t.Fatal("nonfixed login Location")
	}
	return res, body
}

func TestBusinessAuthTLSVisitorJourney(t *testing.T) {
	for _, kind := range []string{"http", "static"} {
		for _, route := range []struct {
			mount string
			strip bool
		}{{"/", false}, {"/site", false}, {"/site", true}} {
			t.Run(fmt.Sprintf("%s%s/strip=%v", kind, route.mount, route.strip), func(t *testing.T) {
				v := newVisitorTLSFixture(t, kind, route.mount, route.strip)
				mount := businessMount(v.s)
				res, body := v.call(t, "GET", mount+"private.txt?next=PRIVATE_QUERY", nil, nil)
				visitorTLSStatus(t, res, body, 401, "required")
				if strings.Contains(body, "PRIVATE SYNTHETIC SITE") || strings.Contains(body, "PRIVATE_QUERY") || v.hits.Load() != 0 {
					t.Fatal("anonymous request escaped gate")
				}
				// This legacy journey explicitly exercises ordinary no-ri root login.
				// Return forms are exercised at protocol level until Task4 integrates assets.
				res, body = v.call(t, "GET", mount+".happy-auth/login", nil, nil)
				visitorTLSStatus(t, res, body, 200, "login")
				action, form := visitorTLSForm(t, body, "login")
				old := form.Get("csrf")
				form.Set("username", "visitor")
				form.Set("password", "SYNTHETIC_BAD_SECRET")
				res, body = v.call(t, "POST", action, form, nil)
				visitorTLSStatus(t, res, body, 401, "credentials")
				if strings.Contains(body, "SYNTHETIC_BAD_SECRET") || strings.Contains(body, old) || v.hits.Load() != 0 {
					t.Fatal("failed proof leaked or reached content")
				}
				res, body = v.call(t, "GET", visitorTLSRetry(t, body), nil, nil)
				action, form = visitorTLSForm(t, body, "login")
				if old == form.Get("csrf") {
					t.Fatal("fresh form reused challenge")
				}
				form.Set("username", "visitor")
				form.Set("password", "correct horse synthetic business password")
				form.Set("next", "https://evil.invalid/body")
				res, body = v.call(t, "POST", action+"&next=https://evil.invalid/query", form, http.Header{"Referer": {"https://evil.invalid/private"}})
				visitorTLSStatus(t, res, body, 303, "")
				if res.Header.Get("Location") != mount {
					t.Fatal("login escaped fixed mount")
				}
				visitorTLSCookie(t, res, httpRoutePrefix(v.s), false)
				res, body = v.call(t, "GET", mount+"private.txt", nil, http.Header{"Authorization": {"Bearer synthetic-must-strip"}, "Cookie": {"happy_session=synthetic-management"}})
				visitorTLSStatus(t, res, body, 200, "")
				if body != "PRIVATE SYNTHETIC SITE" {
					t.Fatal("wrong protected content")
				}
				if kind == "http" {
					want := mount + "private.txt"
					if route.strip {
						want = "/private.txt"
					}
					if path := <-v.paths; path != want || v.hits.Load() != 1 {
						t.Fatal("wrong proxy mapping", path, want)
					}
					requireAuthVary(t, res.Header, "Origin", "Accept-Language")
				} else {
					res, body = v.call(t, "GET", mount+"private.txt", nil, http.Header{"Range": {"bytes=0-6"}})
					visitorTLSStatus(t, res, body, 206, "")
					if body != "PRIVATE" {
						t.Fatal("range changed")
					}
					res, body = v.call(t, "GET", mount+"private.txt", nil, http.Header{"If-None-Match": {`"visitor"`}})
					visitorTLSStatus(t, res, body, 304, "")
					if body != "" {
						t.Fatal("conditional body")
					}
				}
				res, body = v.call(t, "GET", mount+".happy-auth/login?lang=fr&theme=yaolu&return=PRIVATE_QUERY", nil, nil)
				visitorTLSStatus(t, res, body, 200, "session")
				if len(res.Cookies()) != 0 || strings.Contains(body, `name="password"`) || strings.Contains(body, "PRIVATE_QUERY") {
					t.Fatal("session page changed identity or leaked query")
				}
				action, form = visitorTLSForm(t, body, "session")
				if !strings.HasPrefix(action, mount+".happy-auth/logout?") {
					t.Fatal("not logout form")
				}
				res, body = v.call(t, "POST", action+"&return=https://evil.invalid/", form, nil)
				visitorTLSStatus(t, res, body, 303, "")
				if res.Header.Get("Location") != mount {
					t.Fatal("logout escaped fixed mount")
				}
				visitorTLSCookie(t, res, httpRoutePrefix(v.s), true)
				res, body = v.call(t, "GET", mount+"private.txt", nil, nil)
				visitorTLSStatus(t, res, body, 401, "required")
				res, body = v.call(t, "GET", mount+"public/file.txt", nil, nil)
				visitorTLSStatus(t, res, body, 200, "")
				v.b.close()
				for _, runtime := range []*businessAuthRuntime{v.b, nil} {
					v.f.businessAuth.Store(runtime)
					for _, path := range []string{mount + "private.txt", mount + "public/file.txt", mount + ".happy-auth/login"} {
						res, body = v.call(t, "GET", path, nil, nil)
						visitorTLSStatus(t, res, body, 503, "locked")
						if strings.Contains(body, `id="auth-form"`) || strings.Contains(body, `id="auth-retry"`) {
							t.Fatal("locked page offers login unlock")
						}
					}
				}
			})
		}
	}
}

func TestBusinessAuthTLSDisplayMatrix(t *testing.T) {
	v := newVisitorTLSFixture(t, "static", "/site", true)
	for _, locale := range []string{"zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"} {
		for _, theme := range []string{"system", "molin", "jize", "cangqiu", "yaolu"} {
			t.Run(locale+"/"+theme, func(t *testing.T) {
				path := "/site/.happy-auth/login?" + url.Values{"lang": {locale}, "theme": {theme}}.Encode()
				res, body := v.call(t, "GET", path, nil, nil)
				visitorTLSStatus(t, res, body, 200, "login")
				if res.Header.Get("Content-Language") != locale || !strings.Contains(body, `data-theme="`+theme+`"`) {
					t.Fatal("server presentation ignored preferences")
				}
				for _, n := range parseAuthPage(t, body) {
					if n.Data == "select" {
						want := locale
						if authAttr(n, "name") == "theme" {
							want = theme
						}
						selected := 0
						for _, opt := range descendants(n) {
							if opt.Data == "option" && authHasAttr(opt, "selected") {
								selected++
								if authAttr(opt, "value") != want {
									t.Fatal("wrong selected display value")
								}
							}
						}
						if selected != 1 {
							t.Fatal("ambiguous selected display value")
						}
					}
				}
				action, form := visitorTLSForm(t, body, "login")
				if action != path {
					t.Fatal("form display values changed")
				}
				form.Set("username", "visitor")
				form.Set("password", "correct horse synthetic business password")
				res, body = v.call(t, "POST", action, form, nil)
				visitorTLSStatus(t, res, body, 303, "")
				if res.Header.Get("Location") != "/site/" {
					t.Fatal("display values entered success URL")
				}
				res, body = v.call(t, "GET", path, nil, nil)
				visitorTLSStatus(t, res, body, 200, "session")
				action, form = visitorTLSForm(t, body, "session")
				res, body = v.call(t, "POST", action, form, http.Header{"Origin": {"null"}})
				visitorTLSStatus(t, res, body, 403, "forbidden")
				if res.Header.Get("Content-Language") != locale || !strings.Contains(body, `data-theme="`+theme+`"`) || visitorTLSRetry(t, body) != path {
					t.Fatal("error display/recovery lost preferences")
				}
				res, body = v.call(t, "POST", action, form, nil)
				visitorTLSStatus(t, res, body, 303, "")
				if res.Header.Get("Location") != "/site/" {
					t.Fatal("logout display values entered success URL")
				}
			})
		}
	}
}

func TestBusinessAuthTLSOriginAndChallenge(t *testing.T) {
	for _, problem := range []string{"missing-origin", "null-origin", "duplicate-origin", "wrong-port-origin", "invalid-csrf", "expired-csrf", "replayed-csrf"} {
		t.Run(problem, func(t *testing.T) {
			v := newVisitorTLSFixture(t, "http", "/site", true)
			_, body := v.call(t, "GET", "/site/.happy-auth/login", nil, nil)
			action, form := visitorTLSForm(t, body, "login")
			form.Set("username", "visitor")
			form.Set("password", "correct horse synthetic business password")
			headers := http.Header{}
			switch problem {
			case "missing-origin":
				headers["Origin"] = nil
			case "null-origin":
				headers["Origin"] = []string{"null"}
			case "duplicate-origin":
				headers["Origin"] = []string{"https://" + v.authority, "https://" + v.authority}
			case "wrong-port-origin":
				headers["Origin"] = []string{"https://business.test:1"}
			case "invalid-csrf":
				form.Set("csrf", strings.Repeat("0", 48))
			case "expired-csrf":
				key := sha256.Sum256([]byte(form.Get("csrf")))
				v.b.mu.Lock()
				challenge := v.b.challenges[key]
				challenge.expires = time.Now().Add(-time.Second)
				v.b.challenges[key] = challenge
				v.b.mu.Unlock()
			case "replayed-csrf":
				res, body := v.call(t, "POST", action, form, nil)
				visitorTLSStatus(t, res, body, 303, "")
			}
			res, body := v.call(t, "POST", action, form, headers)
			visitorTLSStatus(t, res, body, 403, "forbidden")
			if strings.Contains(body, form.Get("password")) || strings.Contains(body, form.Get("csrf")) || len(res.Cookies()) != 0 || v.hits.Load() != 0 {
				t.Fatal("forbidden request published or leaked authority")
			}
			if strings.Contains(problem, "origin") {
				res, body = v.call(t, "POST", action, form, nil)
				visitorTLSStatus(t, res, body, 303, "") // Origin rejection must not consume the form.
			} else {
				res, body = v.call(t, "GET", visitorTLSRetry(t, body), nil, nil)
				kind := "login"
				if problem == "replayed-csrf" {
					kind = "session"
				}
				visitorTLSStatus(t, res, body, 200, kind)
				_, fresh := visitorTLSForm(t, body, kind)
				if fresh.Get("csrf") == form.Get("csrf") {
					t.Fatal("recovery reused challenge")
				}
			}
		})
	}
}

func TestBusinessAuthTLSCookieBoundaries(t *testing.T) {
	v := newVisitorTLSFixture(t, "static", "/site", true)
	res, _ := v.login(t, "/site/.happy-auth/login")
	cookie := visitorTLSCookie(t, res, "/site", false)
	outside, _ := url.Parse("https://" + v.authority + "/other/")
	if len(v.client.Jar.Cookies(outside)) != 0 {
		t.Fatal("mount cookie sent outside its Path")
	}
	key := sha256.Sum256([]byte(cookie.Value))
	v.b.mu.Lock()
	expiry, timer := v.b.sessions[key].expires, v.b.sessions[key].timer
	v.b.mu.Unlock()
	res, body := v.call(t, "GET", "/site/.happy-auth/login", nil, nil)
	visitorTLSStatus(t, res, body, 200, "session")
	if len(res.Cookies()) != 0 {
		t.Fatal("session GET set a cookie")
	}
	v.b.mu.Lock()
	unchanged := len(v.b.sessions) == 1 && v.b.sessions[key].expires.Equal(expiry) && v.b.sessions[key].timer == timer
	v.b.mu.Unlock()
	if !unchanged {
		t.Fatal("session page renewed identity")
	}
	for _, method := range []string{"GET", "HEAD"} {
		res, body = v.call(t, method, "/site/.happy-auth/logout", nil, nil)
		visitorTLSStatus(t, res, body, 405, "")
		if res.Header.Get("Allow") != "POST" || len(res.Cookies()) != 0 {
			t.Fatal("logout method contract")
		}
	}

	res, body = v.call(t, "GET", "/site/private.txt", nil, http.Header{"Cookie": {cookie.String()}}) // Jar adds the second copy.
	visitorTLSStatus(t, res, body, 401, "required")
	res, body = v.call(t, "GET", "/site/.happy-auth/login", nil, http.Header{"Cookie": {cookie.String()}})
	visitorTLSStatus(t, res, body, 200, "login")
	for _, host := range []string{"other.test:443", "business.test:1"} {
		r, _ := http.NewRequest("GET", "https://"+v.authority+"/site/private.txt", nil)
		r.Host = host
		r.AddCookie(cookie)
		res, e := v.client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil || res.StatusCode != 421 || strings.Contains(string(data), "PRIVATE SYNTHETIC SITE") {
			t.Fatal("cross authority cookie reached content", host, res.StatusCode, e)
		}
	}
	v.b.mu.Lock()
	v.b.sessions[key].expires = time.Now().Add(-time.Second)
	v.b.mu.Unlock()
	res, body = v.call(t, "GET", "/site/private.txt", nil, nil)
	visitorTLSStatus(t, res, body, 401, "required")
	res, body = v.call(t, "GET", "/site/.happy-auth/login", nil, nil)
	visitorTLSStatus(t, res, body, 200, "login")
	action, oldForm := visitorTLSForm(t, body, "login")
	// Restore the test-controlled expiry before generation replacement so the old
	// cookie is demonstrably valid, rather than merely still expired.
	v.b.mu.Lock()
	v.b.sessions[key].expires = expiry
	v.b.mu.Unlock()
	res, body = v.call(t, "GET", "/site/private.txt", nil, nil)
	visitorTLSStatus(t, res, body, 200, "")
	next := newBusinessAuthRuntime(v.s, "visitor", v.b.users["visitor"], func() bool { return true })
	t.Cleanup(next.close)
	v.b.close()
	v.f.businessAuth.Store(next)
	res, body = v.call(t, "GET", "/site/private.txt", nil, nil)
	visitorTLSStatus(t, res, body, 401, "required")
	oldForm.Set("username", "visitor")
	oldForm.Set("password", "correct horse synthetic business password")
	res, body = v.call(t, "POST", action, oldForm, nil)
	visitorTLSStatus(t, res, body, 403, "forbidden")
	res, body = v.call(t, "GET", "/site/.happy-auth/login", nil, nil)
	visitorTLSStatus(t, res, body, 200, "login")
}

func TestBusinessAuthTLSWireHEADConnectionReuse(t *testing.T) {
	for _, kind := range []string{"http", "static"} {
		t.Run(kind, func(t *testing.T) {
			v := newVisitorTLSFixture(t, kind, "/site", true)
			conn, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", v.h.listener.Addr().String(), v.client.Transport.(*http.Transport).TLSClientConfig.Clone())
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			reader := bufio.NewReader(conn)
			for _, tc := range []struct {
				path   string
				status int
				allow  string
				locked bool
			}{{"/site/private.txt", 401, "", false}, {"/site/.happy-auth/login", 405, "GET, POST", false}, {"/site/.happy-auth/logout", 405, "POST", false}, {"/site/.happy-auth/unknown", 404, "", false}, {"/site/private.txt", 503, "", true}, {"/site/public/file.txt", 503, "", true}, {"/site/.happy-auth/login", 503, "", true}} {
				if tc.locked {
					v.b.close()
				}
				_, e = fmt.Fprintf(conn, "HEAD %s HTTP/1.1\r\nHost: %s\r\nAccept: text/html\r\n\r\nGET /site/public/file.txt HTTP/1.1\r\nHost: %s\r\n\r\n", tc.path, v.authority, v.authority)
				if e != nil {
					t.Fatal(e)
				}
				res, e := http.ReadResponse(reader, &http.Request{Method: "HEAD"})
				if e != nil {
					t.Fatal(e)
				}
				body, e := io.ReadAll(res.Body)
				res.Body.Close()
				if e != nil || len(body) != 0 || res.StatusCode != tc.status || res.Header.Get("Allow") != tc.allow || len(res.Cookies()) != 0 || res.Header.Get("Cache-Control") != "no-store" {
					t.Fatal("wire HEAD contract", tc.path, res.StatusCode, e)
				}
				requireAuthVary(t, res.Header, "Authorization", "Cookie")
				if tc.status == 401 || tc.status == 503 {
					requireAuthVary(t, res.Header, "Accept", "Accept-Language")
					if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
						t.Fatal("HEAD representation")
					}
				}
				res, e = http.ReadResponse(reader, &http.Request{Method: "GET"})
				if e != nil {
					t.Fatal("HEAD polluted reusable TLS connection", e)
				}
				_, e = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				want := 200
				if tc.locked {
					want = 503
				}
				if e != nil || res.StatusCode != want {
					t.Fatal("followup public response", e, res.StatusCode)
				}
				v.b.mu.Lock()
				noAuthority := len(v.b.challenges) == 0 && len(v.b.sessions) == 0
				v.b.mu.Unlock()
				if !noAuthority {
					t.Fatal("HEAD created authority")
				}
			}
			v.b.mu.Lock()
			challenges, sessions := len(v.b.challenges), len(v.b.sessions)
			v.b.mu.Unlock()
			if challenges != 0 || sessions != 0 {
				t.Fatal("HEAD created authority")
			}
		})
	}
}

func TestBusinessAuthTLSRetryPolicy(t *testing.T) {
	for _, problem := range []string{"rate", "challenge-capacity", "verification-budget"} {
		t.Run(problem, func(t *testing.T) {
			v := newVisitorTLSFixture(t, "http", "/", false)
			method, path, status, retry := "GET", "/.happy-auth/login", 503, ""
			var form url.Values
			switch problem {
			case "rate":
				v.b.mu.Lock()
				v.b.rates["127.0.0.1"] = businessAuthRate{start: time.Now(), count: 10}
				v.b.mu.Unlock()
				status, retry = 429, "60"
			case "challenge-capacity":
				v.b.mu.Lock()
				for i := 0; i < 128; i++ {
					v.b.challenges[sha256.Sum256([]byte(fmt.Sprint(i)))] = businessAuthChallenge{host: v.authority, expires: time.Now().Add(time.Minute)}
				}
				v.b.mu.Unlock()
			case "verification-budget":
				_, body := v.call(t, "GET", path, nil, nil)
				path, form = visitorTLSForm(t, body, "login")
				form.Set("username", "visitor")
				form.Set("password", "correct horse synthetic business password")
				method, retry = "POST", "1"
				for i := 0; i < cap(businessVerifyBudget); i++ {
					businessVerifyBudget <- struct{}{}
				}
				defer func() {
					for i := 0; i < cap(businessVerifyBudget); i++ {
						<-businessVerifyBudget
					}
				}()
			}
			res, body := v.call(t, method, path, form, nil)
			visitorTLSStatus(t, res, body, status, "busy")
			if res.Header.Get("Retry-After") != retry || len(res.Cookies()) != 0 || v.hits.Load() != 0 {
				t.Fatal("retry policy or authority changed", res.Header)
			}
			if strings.Contains(body, `name="csrf"`) || visitorTLSRetry(t, body) == "" {
				t.Fatal("busy error must require fresh GET")
			}
		})
	}
}

func TestBusinessAuthTLSManagementLogout(t *testing.T) {
	// Unlike the lightweight routing fixture, this commits a real synthetic
	// gateway service and TLS policy to verify the management/business boundary.
	g, p := credentialGateway(t)
	t.Cleanup(g.Close)
	cert, key := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "visitor-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "visitor-cert-save"); e != nil {
		t.Fatal(e)
	}
	s := staticSpec(t, g, "visitor-gateway")
	_, port, e := net.SplitHostPort(s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	s.HTTPHost = net.JoinHostPort("business.test", port)
	s.Enabled = false
	s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}
	s.StaticPolicy = &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "revalidate"}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "visitor-disabled-reserve"); e != nil {
		t.Fatal(e)
	}
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	material, e := g.StageFrontendTLSMaterial(p, "visitor-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	tlsPlan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "visitor-cert", MaterialID: material.ID, Enabled: true, Version: state.Version})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteFrontendTLS(p, tlsPlan.ID, "visitor-tls-enable"); e != nil {
		t.Fatal(e)
	}
	state, e = g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, service := range state.Services {
		if service.Name == s.Name {
			s = service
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
	if job, e := g.Execute(p, plan.ID, "visitor-auth-enable"); e != nil || job.Status != "succeeded" {
		t.Fatal("auth commit", job, e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("synthetic root")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "business.test"}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", s.Listen)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	login := func(client *http.Client) *http.Cookie {
		res, body := visitorTLSCall(t, client, s.HTTPHost, "GET", "/.happy-auth/login", nil, nil)
		visitorTLSStatus(t, res, body, 200, "login")
		action, form := visitorTLSForm(t, body, "login")
		form.Set("username", "visitor")
		form.Set("password", "correct horse synthetic business password")
		res, body = visitorTLSCall(t, client, s.HTTPHost, "POST", action, form, nil)
		visitorTLSStatus(t, res, body, 303, "")
		return visitorTLSCookie(t, res, "/", false)
	}
	fetch := func(client *http.Client, status int) {
		res, body := visitorTLSCall(t, client, s.HTTPHost, "GET", "/", nil, nil)
		visitorTLSStatus(t, res, body, status, "")
		if status == 200 && !strings.Contains(body, "Public fixture") {
			t.Fatal("committed content missing")
		}
	}
	first := login(client)
	fetch(client, 200)
	g.RevokeAccountSession(p)
	fetch(client, 200)
	secondClient := *client
	secondClient.Jar, e = cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	second := login(&secondClient)
	if first.Value == second.Value {
		t.Fatal("new visitor reused old session")
	}
	fetch(&secondClient, 200)
	res, body := visitorTLSCall(t, client, s.HTTPHost, "GET", "/.happy-auth/login", nil, nil)
	visitorTLSStatus(t, res, body, 200, "session")
	action, form := visitorTLSForm(t, body, "session")
	res, body = visitorTLSCall(t, client, s.HTTPHost, "POST", action, form, nil)
	visitorTLSStatus(t, res, body, 303, "")
	fetch(client, 401)
	fetch(&secondClient, 200)
	g.Close()
}

package core

import (
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Model the origin-form RequestURI received by the actual HTTP listener, not
// httptest's absolute target shortcut, which the canonical-path guard rejects.
func visitorRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.RequestURI = r.URL.RequestURI()
	r.URL.Scheme, r.URL.Host = "", ""
	return r
}

func visitorRuntime(t *testing.T, mount string) (*businessAuthRuntime, Spec) {
	t.Helper()
	b, s := syntheticBusinessRuntime(t)
	s.HTTPAuth.Mode = "session"
	s.HTTPPathPrefix = mount
	b.binding.policyDigest = digest(s)
	return b, s
}
func visitorHTTP(t *testing.T, b *businessAuthRuntime, s Spec, method, path, body, accept string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := visitorRequest(method, "https://"+httpRouteAuthority(s)+path, strings.NewReader(body))
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Accept", accept)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://"+r.Host)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	if method == "POST" {
		serveBusinessAuthTestRoute(t, w, r, s, b)
	} else {
		_, release, _ := b.gate(businessAuthWriter{w}, r, s)
		release()
	}
	return w
}
func visitorCSRF(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	match := regexp.MustCompile(`name="csrf" value="([a-f0-9]{48})"`).FindStringSubmatch(w.Body.String())
	if w.Code != 200 || len(match) != 2 {
		t.Fatalf("challenge: status=%d body=%s", w.Code, w.Body.String())
	}
	return match[1]
}
func visitorLogin(t *testing.T, b *businessAuthRuntime, s Spec) *http.Cookie {
	t.Helper()
	path := businessMount(s) + ".happy-auth/login"
	csrf := visitorCSRF(t, visitorHTTP(t, b, s, "GET", path, "", "text/html"))
	form := url.Values{"csrf": {csrf}, "username": {"visitor"}, "password": {"correct horse synthetic business password"}}.Encode()
	w := visitorHTTP(t, b, s, "POST", path, form, "text/html")
	if w.Code != 303 {
		t.Fatalf("login %d %s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("login cookie")
	}
	return cookies[0]
}
func hasVisitorKind(w *httptest.ResponseRecorder, kind string) bool {
	return strings.Contains(w.Body.String(), `data-kind="`+kind+`"`)
}
func requireAuthVary(t *testing.T, h http.Header, names ...string) {
	t.Helper()
	if len(h.Values("Vary")) != 1 {
		t.Fatalf("Vary must be one merged field: %v", h.Values("Vary"))
	}
	seen := map[string]int{}
	for _, v := range strings.Split(h.Get("Vary"), ",") {
		seen[strings.ToLower(strings.TrimSpace(v))]++
	}
	for _, name := range names {
		if seen[strings.ToLower(name)] != 1 {
			t.Errorf("Vary %s count=%d: %v", name, seen[strings.ToLower(name)], h)
		}
	}
}

func TestBusinessAuthHTMLNegotiation(t *testing.T) {
	b, s := visitorRuntime(t, "/site")
	for _, tc := range []struct {
		method, accept string
		html           bool
	}{
		{"GET", "text/html", true}, {"GET", "application/json, text/html;q=0.5", true}, {"GET", "", false}, {"GET", "*/*", false}, {"GET", "text/*", false}, {"GET", "application/json", false}, {"GET", "text/html;q=0", false}, {"GET", "text/html;q=NaN", false}, {"GET", "text/html;q=Infinity", false}, {"GET", "text/html;q=1.1", false}, {"POST", "text/html", false}, {"OPTIONS", "text/html", false},
	} {
		t.Run(tc.method+tc.accept, func(t *testing.T) {
			w := visitorHTTP(t, b, s, tc.method, "/site/private?lang=fr&next=SECRET_REQUEST", "", tc.accept)
			if w.Code != 401 || w.Header().Get("Location") != "" {
				t.Fatal(w.Code, w.Header())
			}
			if hasVisitorKind(w, "required") != tc.html {
				t.Fatal("representation", w.Body.String())
			}
			if tc.html {
				if !strings.Contains(w.Body.String(), `href="/site/.happy-auth/login?lang=en&amp;theme=system"`) || strings.Contains(w.Body.String(), "SECRET_REQUEST") || strings.Contains(w.Body.String(), `name="csrf"`) {
					t.Fatal("entry propagation/challenge")
				}
				requireAuthVary(t, w.Header(), "Accept", "Accept-Language", "Authorization", "Cookie")
			} else if w.Body.String() != "business_auth_required\n" {
				t.Fatal(w.Body.String())
			}
		})
	}
	if len(b.challenges) != 0 || len(b.sessions) != 0 {
		t.Fatal("ordinary denial created authority")
	}
	basic, bs := syntheticBusinessRuntime(t)
	w := visitorHTTP(t, basic, bs, "GET", "/", "", "text/html")
	if hasVisitorKind(w, "required") || w.Header().Get("WWW-Authenticate") == "" || w.Body.String() != "business_auth_required\n" {
		t.Fatal("Basic semantics changed")
	}
	r := visitorRequest("GET", "https://business.test:18888/site/private", nil)
	r.Header.Add("Accept", "application/json")
	r.Header.Add("Accept", "text/html;q=0.2")
	w = httptest.NewRecorder()
	_, release, _ := b.gate(w, r, s)
	release()
	if !hasVisitorKind(w, "required") {
		t.Fatal("multiple Accept fields")
	}
}

func TestBusinessAuthHEADAndMethods(t *testing.T) {
	b, s := visitorRuntime(t, "/site")
	cookie := visitorLogin(t, b, s)
	key, _ := b.requestToken(func() *http.Request { r := visitorRequest("GET", "/", nil); r.AddCookie(cookie); return r }())
	expiry, timer := b.sessions[key].expires, b.sessions[key].timer
	for _, tc := range []struct {
		method, path, allow string
		status              int
		html                bool
	}{
		{"HEAD", "/site/private", "", 401, true}, {"HEAD", "/site/.happy-auth/login", "GET, POST", 405, false}, {"GET", "/site/.happy-auth/logout", "POST", 405, false}, {"HEAD", "/site/.happy-auth/logout", "POST", 405, false}, {"PUT", "/site/.happy-auth/login", "GET, POST", 405, false}, {"HEAD", "/site/.happy-auth/unknown", "", 404, false},
	} {
		before := len(b.challenges)
		var cookies []*http.Cookie
		if tc.path != "/site/private" {
			cookies = append(cookies, cookie)
		}
		w := visitorHTTP(t, b, s, tc.method, tc.path, "", "text/html", cookies...)
		if w.Code != tc.status || w.Header().Get("Allow") != tc.allow {
			t.Fatalf("%s %s: %d %v", tc.method, tc.path, w.Code, w.Header())
		}
		if tc.method == "HEAD" && w.Body.Len() != 0 {
			t.Error("HEAD wrote a body", tc.path)
		}
		if tc.html && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Error("HEAD representation")
		}
		if len(b.challenges) != before || len(b.sessions) != 1 || !b.sessions[key].expires.Equal(expiry) || b.sessions[key].timer != timer || len(w.Result().Cookies()) != 0 {
			t.Fatal("method changed authority")
		}
	}
}

func TestBusinessAuthAuthCachePreservesVary(t *testing.T) {
	w := httptest.NewRecorder()
	w.Header().Add("Vary", "Origin, accept")
	w.Header().Add("Vary", "Cookie, ACCEPT-LANGUAGE, origin, *")
	writer := businessAuthWriter{w}
	for i := 0; i < 3; i++ {
		authCache(w.Header())
	}
	writer.WriteHeader(401)
	w.Header().Set("Cache-Control", "public")
	_, _ = writer.Write([]byte("denied"))
	requireAuthVary(t, w.Header(), "Origin", "Accept", "Accept-Language", "Authorization", "Cookie", "*")
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("writer lost no-store")
	}
	b, s := visitorRuntime(t, "")
	r := visitorRequest("GET", "https://business.test:18888/.happy-auth/login", nil)
	w = httptest.NewRecorder()
	w.Header().Add("Vary", "Origin")
	_, release, _ := b.gate(businessAuthWriter{w}, r, s)
	release()
	requireAuthVary(t, w.Header(), "Origin", "Accept-Language", "Authorization", "Cookie")
}

func TestBusinessAuthSessionPageNoRenewal(t *testing.T) {
	b, s := visitorRuntime(t, "/site")
	cookie := visitorLogin(t, b, s)
	r := visitorRequest("GET", "/", nil)
	r.AddCookie(cookie)
	key, _ := b.requestToken(r)
	session := b.sessions[key]
	expiry, timer := session.expires, session.timer
	w := visitorHTTP(t, b, s, "GET", "/site/.happy-auth/login?lang=fr&theme=yaolu", "", "", cookie)
	if !hasVisitorKind(w, "session") || !strings.Contains(w.Body.String(), `action="/site/.happy-auth/logout?lang=fr&amp;theme=yaolu"`) || strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatal("signed-in presentation", w.Code)
	}
	visitorCSRF(t, w)
	if len(b.sessions) != 1 || b.sessions[key] != session || !session.expires.Equal(expiry) || session.timer != timer || len(w.Result().Cookies()) != 0 {
		t.Fatal("GET renewed session")
	}
	for _, tc := range []string{"duplicate", "foreign-generation", "foreign-host", "expired"} {
		t.Run(tc, func(t *testing.T) {
			request := visitorRequest("GET", "https://business.test:18888/site/.happy-auth/login", nil)
			request.AddCookie(cookie)
			switch tc {
			case "duplicate":
				request.AddCookie(cookie)
			case "foreign-generation":
				request.Header.Del("Cookie")
				request.AddCookie(&http.Cookie{Name: "__Secure-happy-business-other", Value: cookie.Value})
			case "foreign-host":
				request.Host = "other.test:18888"
			case "expired":
				b.mu.Lock()
				session.expires = time.Now().Add(-time.Second)
				b.mu.Unlock()
			}
			out := httptest.NewRecorder()
			_, release, _ := b.gate(out, request, s)
			release()
			if !hasVisitorKind(out, "login") {
				t.Fatal("invalid cookie showed session", out.Code)
			}
		})
	}
}

func TestBusinessAuthFriendlyErrorsAndRetry(t *testing.T) {
	for _, accept := range []string{"text/html", "application/json"} {
		for _, failure := range []string{"credentials", "origin", "duplicate-origin", "expired", "replay", "rate", "budget", "capacity", "locked"} {
			t.Run(accept+"/"+failure, func(t *testing.T) {
				b, s := visitorRuntime(t, "")
				path := "/.happy-auth/login?lang=fr&theme=molin"
				csrf := visitorCSRF(t, visitorHTTP(t, b, s, "GET", path, "", "text/html"))
				form := url.Values{"csrf": {csrf}, "username": {"visitor"}, "password": {"SYNTHETIC_BAD_SECRET"}}.Encode()
				want, kind, retry := 401, "credentials", ""
				request := visitorRequest("POST", "https://"+httpRouteAuthority(s)+path, strings.NewReader(form))
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				request.Header.Set("Origin", "https://business.test:18888")
				request.Header.Set("Accept", accept)
				switch failure {
				case "origin":
					request.Header.Del("Origin")
					want, kind = 403, "forbidden"
				case "duplicate-origin":
					request.Header.Add("Origin", "https://business.test:18888")
					want, kind = 403, "forbidden"
				case "expired":
					b.mu.Lock()
					c := b.challenges[sha256.Sum256([]byte(csrf))]
					c.expires = time.Now().Add(-time.Second)
					b.challenges[sha256.Sum256([]byte(csrf))] = c
					b.mu.Unlock()
					want, kind = 403, "forbidden"
				case "replay":
					_ = visitorHTTP(t, b, s, "POST", path, form, accept)
					want, kind = 403, "forbidden"
				case "rate":
					b.mu.Lock()
					b.rates["192.0.2.1"] = businessAuthRate{start: time.Now(), count: 10}
					b.mu.Unlock()
					want, kind, retry = 429, "busy", "60"
				case "budget":
					for i := 0; i < cap(businessVerifyBudget); i++ {
						businessVerifyBudget <- struct{}{}
					}
					defer func() {
						for i := 0; i < cap(businessVerifyBudget); i++ {
							<-businessVerifyBudget
						}
					}()
					want, kind, retry = 503, "busy", "1"
				case "capacity":
					b.mu.Lock()
					for len(b.challenges) < 128 {
						b.challenges[sha256.Sum256([]byte(NewID()))] = businessAuthChallenge{host: request.Host, expires: time.Now().Add(time.Minute)}
					}
					b.mu.Unlock()
					request.Method = "GET"
					want, kind = 503, "busy"
				case "locked":
					b.close()
					want, kind = 503, "locked"
				}
				before := len(b.challenges)
				w := httptest.NewRecorder()
				_, release, _ := b.gate(businessAuthWriter{w}, request, s)
				release()
				if w.Code != want || w.Header().Get("Retry-After") != retry {
					t.Fatalf("status/retry %d %v", w.Code, w.Header())
				}
				if strings.Contains(w.Body.String(), "SYNTHETIC_BAD_SECRET") || strings.Contains(w.Body.String(), `name="csrf"`) || len(b.challenges) > before || len(w.Result().Cookies()) != 0 {
					t.Fatal("error echoed/reissued authority")
				}
				if accept == "text/html" {
					if !hasVisitorKind(w, kind) || w.Header().Get("Content-Language") != "fr" {
						t.Fatal("friendly error state", kind, w.Body.String())
					}
					if kind == "locked" && strings.Contains(w.Body.String(), `id="auth-retry"`) {
						t.Fatal("locked advertised login")
					}
					if kind != "locked" && !strings.Contains(w.Body.String(), `href="/.happy-auth/login?lang=fr&amp;theme=molin"`) {
						t.Fatal("fresh form lost safe preferences")
					}
					requireAuthVary(t, w.Header(), "Accept", "Accept-Language", "Authorization", "Cookie")
				} else if strings.Contains(w.Body.String(), "<html") {
					t.Fatal("nonbrowser error changed")
				}
			})
		}
	}
}

func TestBusinessAuthFixedMountAndPreferences(t *testing.T) {
	for _, mount := range []string{"/", "/site"} {
		t.Run(mount, func(t *testing.T) {
			b, s := visitorRuntime(t, mount)
			login := businessMount(s) + ".happy-auth/login?lang=eo&theme=cangqiu&next=https://evil.invalid/path&return=SECRET"
			csrf := visitorCSRF(t, visitorHTTP(t, b, s, "GET", login, "", "text/html"))
			form := url.Values{"csrf": {csrf}, "username": {"visitor"}, "password": {"correct horse synthetic business password"}, "next": {"https://evil.invalid/"}}.Encode()
			w := visitorHTTP(t, b, s, "POST", login, form, "text/html")
			if w.Code != 303 || w.Header().Get("Location") != businessMount(s) {
				t.Fatal("login destination", w.Code, w.Header())
			}
			cookie := w.Result().Cookies()[0]
			if cookie.Path != httpRoutePrefix(s) || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Domain != "" {
				t.Fatal("cookie weakened")
			}
			csrf = visitorCSRF(t, visitorHTTP(t, b, s, "GET", login, "", "text/html", cookie))
			logout := businessMount(s) + ".happy-auth/logout?lang=eo&theme=cangqiu&return=https://evil.invalid/"
			w = visitorHTTP(t, b, s, "POST", logout, url.Values{"csrf": {csrf}}.Encode(), "text/html", cookie)
			if w.Code != 303 || w.Header().Get("Location") != businessMount(s) || len(b.sessions) != 0 {
				t.Fatal("logout destination/revocation", w.Code, w.Header())
			}
		})
	}
}

func TestBusinessAuthMissingRuntimeExclusions(t *testing.T) {
	b, s := visitorRuntime(t, "")
	b.close()
	for _, runtime := range []*businessAuthRuntime{nil, b} {
		for _, secure := range []bool{false, true} {
			for _, path := range []string{"/", "/public/file", "/.happy-auth/login"} {
				for _, method := range []string{"GET", "HEAD"} {
					r := visitorRequest(method, "https://"+httpRouteAuthority(s)+path, nil)
					if !secure {
						r.TLS = nil
					}
					r.Header.Set("Accept", "text/html")
					w := httptest.NewRecorder()
					_, release, ok := runtime.gate(w, r, s)
					release()
					if ok || w.Code != 503 || strings.Contains(w.Body.String(), `name="password"`) {
						t.Fatal("missing runtime escaped closed gate", path, w.Code)
					}
					if method == "HEAD" && w.Body.Len() != 0 {
						t.Error("locked HEAD body")
					}
					if !secure && strings.Contains(w.Body.String(), "<html") {
						t.Error("plaintext runtime lock rendered HTML")
					}
				}
			}
		}
	}
	live, ls := visitorRuntime(t, "")
	r := visitorRequest("GET", "http://business.test:18888/", nil)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	_, release, _ := live.gate(w, r, ls)
	release()
	if w.Code != 426 || w.Body.String() != "business_auth_https_required\n" {
		t.Fatal("nonTLS semantics", w.Code, w.Body.String())
	}
}

func TestBusinessAuthSessionCommittedGenerationSurvivesManagementLogout(t *testing.T) {
	g, p := credentialGateway(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("synthetic")) }))
	defer up.Close()
	s := Spec{Name: "business-session", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
	_, port, err := net.SplitHostPort(s.Listen)
	if err != nil {
		t.Fatal(err)
	}
	s.HTTPHost = net.JoinHostPort("business.test", port)
	stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	if job, e := g.Execute(p, plan.ID, "session-activate"); e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	b := g.businessAuthRuntimes[s.Name]
	cookie := visitorLogin(t, b, s)
	g.RevokeAccountSession(p)
	r := visitorRequest("GET", "https://"+httpRouteAuthority(s)+"/", nil)
	r.AddCookie(cookie)
	_, release, ok := b.gate(httptest.NewRecorder(), r, s)
	release()
	if !ok {
		t.Fatal("management logout revoked old business cookie")
	}
	second := visitorLogin(t, b, s)
	if second.Value == cookie.Value || len(b.sessions) != 2 {
		t.Fatal("management logout blocked new visitor")
	}
	g.Close()
}

func TestBusinessAuthSessionLookupLosesRuntimeAsLocked(t *testing.T) {
	b, s := visitorRuntime(t, "")
	cookie := visitorLogin(t, b, s)
	calls := 0
	b.live = func() bool { calls++; return calls == 1 }
	w := visitorHTTP(t, b, s, "GET", "/", "", "text/html", cookie)
	if w.Code != 503 || !hasVisitorKind(w, "locked") {
		t.Fatalf("lost runtime must not invite login: status=%d", w.Code)
	}
}

type visitorReadTracker struct {
	reader io.Reader
	reads  int
}

func (r *visitorReadTracker) Read(p []byte) (int, error) { r.reads++; return r.reader.Read(p) }
func TestBusinessAuthRejectsOriginBeforeReadingCredentialBody(t *testing.T) {
	for _, failure := range []string{"missing", "null", "duplicate", "content-type"} {
		t.Run(failure, func(t *testing.T) {
			b, s := visitorRuntime(t, "")
			csrf := visitorCSRF(t, visitorHTTP(t, b, s, "GET", "/.happy-auth/login", "", "text/html"))
			body := &visitorReadTracker{reader: strings.NewReader(url.Values{"csrf": {csrf}, "username": {"visitor"}, "password": {"synthetic"}}.Encode())}
			r := visitorRequest("POST", "https://business.test:18888/.happy-auth/login?lang=fr", body)
			r.Header.Set("Origin", "https://business.test:18888")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Accept", "text/html")
			switch failure {
			case "missing":
				r.Header.Del("Origin")
			case "null":
				r.Header.Set("Origin", "null")
			case "duplicate":
				r.Header.Add("Origin", "https://business.test:18888")
			case "content-type":
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
			}
			w := httptest.NewRecorder()
			_, release, _ := b.gate(w, r, s)
			release()
			if w.Code != 403 || !hasVisitorKind(w, "forbidden") || body.reads != 0 || len(b.challenges) != 1 {
				t.Fatalf("early guard changed: status=%d reads=%d challenges=%d", w.Code, body.reads, len(b.challenges))
			}
		})
	}
}
func TestBusinessAuthConcurrentChallengeConsumedOnlyOnce(t *testing.T) {
	b, s := visitorRuntime(t, "")
	csrf := visitorCSRF(t, visitorHTTP(t, b, s, "GET", "/.happy-auth/login", "", "text/html"))
	form := url.Values{"csrf": {csrf}, "username": {"visitor"}, "password": {"wrong synthetic password"}}.Encode()
	results := make(chan int, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() { <-start; results <- visitorHTTP(t, b, s, "POST", "/.happy-auth/login", form, "text/html").Code }()
	}
	close(start)
	statuses := map[int]int{}
	for i := 0; i < 2; i++ {
		statuses[<-results]++
	}
	if statuses[401] != 1 || statuses[403] != 1 || len(b.challenges) != 0 || len(b.sessions) != 0 {
		t.Fatalf("challenge replay: %v", statuses)
	}
}

// The legacy no-ri unit journeys now dispatch their final POST through a real
// owner/provider. Missing production scopes must fail closed, not gain a test fallback.
func serveBusinessAuthTestRoute(t *testing.T, w http.ResponseWriter, r *http.Request, s Spec, b *businessAuthRuntime) {
	t.Helper()
	h := &sharedHTTPListener{tlsEnabled: true}
	h.frontendTLS.Store(returnFrontendFixture(t))
	f := &forward{spec: s}
	f.businessAuth.Store(b)
	f.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, release, _ := b.gate(w, r, s); release() })}
	h.publish([]httpRoute{{spec: s, forward: f}})
	host, _, _ := net.SplitHostPort(r.Host)
	r.TLS = &tls.ConnectionState{ServerName: host}
	h.ServeHTTP(w, r)
}

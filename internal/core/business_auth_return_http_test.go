package core

import (
	"context"
	"crypto/sha256"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Real selected-route dispatch, provider-backed TLS, password verifier and gate.
// These tests catch a mount fallback, unbound proof, renewed session, or a second
// commit. The UI resources are a later task: protocol fields are submitted here.
type returnHTTPFixture struct {
	t    *testing.T
	b    *businessAuthRuntime
	s    Spec
	h    *sharedHTTPListener
	hits atomic.Int32
}

func newReturnHTTPFixture(t *testing.T) *returnHTTPFixture {
	b, s, h, r := returnRuntimeFixture(t, "static")
	proof, _ := syntheticBusinessRuntime(t)
	b.users["visitor"] = proof.users["visitor"]
	b.fallback = proof.fallback
	f := &returnHTTPFixture{t: t, b: b, s: s, h: h}
	scope, _ := businessReturnScopeFrom(r)
	scope.forward.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, release, ok := b.gate(w, r, s)
		defer release()
		if ok {
			if out.Header.Get("Authorization") != "" || strings.Contains(out.Header.Get("Cookie"), b.cookieName) {
				t.Error("credentials escaped gate")
			}
			f.hits.Add(1)
			w.WriteHeader(204)
		}
	})
	return f
}
func (f *returnHTTPFixture) request(method, path string, form url.Values, cookie *http.Cookie) *http.Request {
	r := returnRequest(f.t, "app.business.test", path)
	r.Method = method
	r.Header.Set("Accept", "text/html")
	if form != nil {
		body := form.Encode()
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://"+r.Host)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}
func (f *returnHTTPFixture) serve(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}
func (f *returnHTTPFixture) call(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	return f.serve(f.request(method, path, form, cookie))
}
func (f *returnHTTPFixture) intent(target string) string {
	w := f.call("GET", target, nil, nil)
	if w.Code != 401 || len(f.b.challenges) != 0 && len(f.b.returns) == 0 {
		f.t.Fatalf("gate %d", w.Code)
	}
	for _, n := range parseAuthPage(f.t, w.Body.String()) {
		if authAttr(n, "id") == "auth-retry" {
			u, _ := url.Parse(authAttr(n, "href"))
			token := u.Query().Get("ri")
			if len(token) == 48 {
				return token
			}
		}
	}
	f.t.Fatal("401 did not issue a return intent link")
	return ""
}
func (f *returnHTTPFixture) loginCSRF(ri string, cookie *http.Cookie) string {
	p := "/site/.happy-auth/login"
	if ri != "" {
		p += "?ri=" + ri
	}
	return visitorCSRF(f.t, f.call("GET", p, nil, cookie))
}
func returnProof(csrf, ri string) url.Values {
	v := url.Values{"csrf": {csrf}, "username": {"visitor"}, "password": {"correct horse synthetic business password"}}
	if ri != "" {
		v.Set("ri", ri)
	}
	return v
}
func requireReturnStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status=%d want=%d headers=%v", w.Code, status, w.Header())
	}
}
func TestBusinessAuthReturnHTTPJourney(t *testing.T) {
	f := newReturnHTTPFixture(t)
	target := "/site/a%20b%3Fc?x=2&x=1&q=a+b&q=a%20b&token=SECRET_TARGET"
	ri := f.intent(target)
	if len(f.b.challenges) != 0 {
		t.Fatal("401 allocated a challenge")
	}
	key := sha256.Sum256([]byte(ri))
	expiry := f.b.returns[key].expires
	csrf := f.loginCSRF(ri, nil)
	form := returnProof(csrf, ri)
	form.Set("password", "BAD_PASSWORD")
	w := f.call("POST", "/site/.happy-auth/login", form, nil)
	requireReturnStatus(t, w, 401)
	if !hasVisitorKind(w, "credentials") || !strings.Contains(w.Body.String(), "ri="+ri) || strings.Contains(w.Body.String(), "BAD_PASSWORD") {
		t.Fatal("failed proof retry lost intent or exposed password")
	}
	next := f.loginCSRF(ri, nil)
	if csrf == next || f.b.returns[key].expires != expiry {
		t.Fatal("renewed proof/intent")
	}
	w = f.call("POST", "/site/.happy-auth/login", returnProof(next, ri), nil)
	requireReturnStatus(t, w, 303)
	if w.Header().Get("Location") != target || w.Body.Len() != 0 || f.hits.Load() != 0 || len(f.b.returns) != 0 || len(f.b.challenges) != 0 {
		t.Fatal("return commit/side effects", w.Header())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != "/site" || cookies[0].MaxAge != 1800 || cookies[0].Domain != "" {
		t.Fatal("cookie contract", cookies)
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("redirect privacy")
	}
	requireReturnStatus(t, f.call("GET", target, nil, cookies[0]), 204)
	if f.hits.Load() != 1 {
		t.Fatal("upstream not exactly one explicit GET")
	}
	csrf = f.loginCSRF("", nil)
	w = f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ""), nil)
	requireReturnStatus(t, w, 303)
	if w.Header().Get("Location") != "/site/" {
		t.Fatal("no-ri mount")
	}
}
func TestBusinessAuthReturnChallengeBinding(t *testing.T) {
	for _, mode := range []string{"duplicate-get", "malformed-get", "post-query", "duplicate-form", "foreign-key", "extra-key", "purpose", "origin", "content-type", "old-csrf", "expired", "unknown-csrf-expired"} {
		t.Run(mode, func(t *testing.T) {
			f := newReturnHTTPFixture(t)
			ri := f.intent("/site/a?private=SECRET_TARGET")
			csrf := f.loginCSRF(ri, nil)
			form := returnProof(csrf, ri)
			path := "/site/.happy-auth/login"
			want := 403
			switch mode {
			case "duplicate-get":
				requireReturnStatus(t, f.call("GET", path+"?ri="+ri+"&ri="+ri, nil, nil), 410)
				return
			case "malformed-get":
				requireReturnStatus(t, f.call("GET", path+"?ri=bad", nil, nil), 410)
				return
			case "post-query":
				path += "?ri=" + ri
			case "duplicate-form":
				form.Add("ri", ri)
			case "foreign-key":
				form.Set("ri", strings.Repeat("a", 48))
			case "extra-key":
				csrf = f.loginCSRF("", nil)
				form.Set("csrf", csrf)
			case "purpose":
				path = "/site/.happy-auth/logout"
			case "expired", "unknown-csrf-expired":
				f.b.mu.Lock()
				key := sha256.Sum256([]byte(ri))
				e := f.b.returns[key]
				e.expires = time.Now().Add(-time.Second)
				f.b.returns[key] = e
				f.b.mu.Unlock()
				want = 410
				if mode == "unknown-csrf-expired" {
					form.Set("csrf", strings.Repeat("f", 48))
					want = 403
				}
			case "old-csrf":
				wrong := returnProof(csrf, ri)
				wrong.Set("password", "wrong")
				requireReturnStatus(t, f.call("POST", path, wrong, nil), 401)
			}
			r := f.request("POST", path, form, nil)
			if mode == "origin" || mode == "content-type" {
				bomb := &returnUnreadBody{}
				r.Body = bomb
				if mode == "origin" {
					r.Header.Set("Origin", "https://evil.invalid")
				} else {
					r.Header.Set("Content-Type", "text/plain")
				}
				w := f.serve(r)
				requireReturnStatus(t, w, 403)
				if bomb.read || len(f.b.challenges) != 1 {
					t.Fatal("pre-body fence consumed state")
				}
				return
			}
			w := f.serve(r)
			requireReturnStatus(t, w, want)
			if len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "SECRET_TARGET") || f.hits.Load() != 0 {
				t.Fatal("failed proof leaked authority")
			}
			if want == 410 && (!hasVisitorKind(w, "return-unavailable") || strings.Contains(w.Body.String(), `id="auth-form"`)) {
				t.Fatal("410 renderer contract")
			}
		})
	}
}

type returnUnreadBody struct{ read bool }

func (b *returnUnreadBody) Read([]byte) (int, error) { b.read = true; return 0, io.EOF }
func (*returnUnreadBody) Close() error               { return nil }
func TestBusinessAuthReturnSessionContinue(t *testing.T) {
	for _, mode := range []string{"continue", "expired-session", "expired-logout", "pair-cap"} {
		t.Run(mode, func(t *testing.T) {
			f := newReturnHTTPFixture(t)
			csrf := f.loginCSRF("", nil)
			w := f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ""), nil)
			requireReturnStatus(t, w, 303)
			cookie := w.Result().Cookies()[0]
			key := sha256.Sum256([]byte(cookie.Value))
			session := f.b.sessions[key]
			expiry := session.expires
			ri := f.intent("/site/original")
			r := f.request("GET", "/site/.happy-auth/login?ri="+ri, nil, cookie)
			// Obtain exactly the actual selected scope for the frozen allocator interface.
			var selected *http.Request
			oldHandler := f.h.routes[0].forward.server.Handler
			f.h.routes[0].forward.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { selected = r })
			f.serve(r)
			f.h.routes[0].forward.server.Handler = oldHandler
			if mode == "pair-cap" {
				f.b.mu.Lock()
				for i := 0; i < 127; i++ {
					f.b.challenges[sha256.Sum256([]byte(NewID()))] = businessAuthChallenge{host: r.Host, expires: time.Now().Add(time.Minute)}
				}
				f.b.mu.Unlock()
			}
			logout, cont, ok := f.b.issueAuthChallenges(selected, f.s, businessReturnPage{Token: ri, State: businessReturnReady}, true)
			if mode == "pair-cap" {
				if ok || logout != "" || cont != "" || len(f.b.challenges) != 127 {
					t.Fatal("non-atomic pair capacity")
				}
				return
			}
			if !ok || logout == cont || cont == "" || len(f.b.challenges) != 2 {
				t.Fatal("independent purpose challenges")
			}
			if f.b.sessions[key] != session || session.expires != expiry {
				t.Fatal("GET renewed session")
			}
			if mode == "expired-session" {
				f.b.mu.Lock()
				session.expires = time.Now().Add(-time.Second)
				f.b.mu.Unlock()
			}
			if mode == "expired-logout" {
				f.b.mu.Lock()
				rk := sha256.Sum256([]byte(ri))
				e := f.b.returns[rk]
				e.expires = time.Now().Add(-time.Second)
				f.b.returns[rk] = e
				f.b.pruneReturnsLocked(time.Now())
				f.b.armReturnTimerLocked()
				f.b.mu.Unlock()
			}
			path := "/site/.happy-auth/login"
			form := returnProof(cont, ri)
			if mode == "expired-logout" {
				path = "/site/.happy-auth/logout"
				form = returnProof(logout, ri)
			}
			w = f.call("POST", path, form, cookie)

			if mode == "expired-session" {
				requireReturnStatus(t, w, 401)
				if !hasVisitorKind(w, "session-expired") || hasVisitorKind(w, "credentials") || !strings.Contains(w.Body.String(), "ri="+ri) {
					t.Fatal("continue expiry presented as password failure")
				}
				return
			}
			requireReturnStatus(t, w, 303)
			if mode == "expired-logout" {
				if f.b.sessions[key] != nil || w.Header().Get("Location") != "/site/" || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge != -1 {
					t.Fatal("expired ri prevented logout")
				}
				return
			}
			if len(w.Result().Cookies()) != 0 || session.expires != expiry || len(f.b.sessions) != 1 || w.Header().Get("Location") != "/site/original" || len(f.b.challenges) != 0 {
				t.Fatal("continue renewed grant or retained challenges")
			}
		})
	}
}

// The live callback already belongs to production authority. Stopping its
// fourth POST check pauses after actual password derivation, before commit.
// No production hook, sleeps or fabricated successful verification are needed.
func returnPostBarrier(t *testing.T, f *returnHTTPFixture, at int32) (<-chan struct{}, func(), *atomic.Bool) {
	t.Helper()
	reached, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	revoked := new(atomic.Bool)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	f.b.live = func() bool {
		if !f.h.mu.TryLock() {
			t.Error("live called under listener lock")
		} else {
			f.h.mu.Unlock()
		}
		if !f.b.mu.TryLock() {
			t.Error("live called under runtime lock")
		} else {
			f.b.mu.Unlock()
		}
		if calls.Add(1) == at {
			close(reached)
			<-release
		}
		return !revoked.Load()
	}
	return reached, unblock, revoked
}
func TestBusinessAuthReturnTabsAndCommitRace(t *testing.T) {
	for _, mode := range []string{"two-tabs", "same-ri", "publish", "revoke", "close", "final-revoke", "response-lost"} {
		t.Run(mode, func(t *testing.T) {
			f := newReturnHTTPFixture(t)
			ri := f.intent("/site/first?x=2&x=1")
			csrf := f.loginCSRF(ri, nil)
			secondRI := ri
			if mode == "two-tabs" {
				secondRI = f.intent("/site/second?z=%2F")
			}
			second := f.loginCSRF(secondRI, nil)
			if mode == "two-tabs" || mode == "response-lost" {
				w := f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ri), nil)
				requireReturnStatus(t, w, 303)
				if w.Header().Get("Location") != "/site/first?x=2&x=1" {
					t.Fatal("first tab crossed targets")
				}
				if mode == "two-tabs" {
					w = f.call("POST", "/site/.happy-auth/login", returnProof(second, secondRI), nil)
					requireReturnStatus(t, w, 303)
					if w.Header().Get("Location") != "/site/second?z=%2F" || len(f.b.sessions) != 2 {
						t.Fatal("second tab crossed targets")
					}
				} else {
					// Occupy the password budget: a repeated consumed POST must still be 403,
					// not reach the verifier and produce a busy response or a second grant.
					for i := 0; i < cap(businessVerifyBudget); i++ {
						businessVerifyBudget <- struct{}{}
					}
					w = f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ri), nil)
					for i := 0; i < cap(businessVerifyBudget); i++ {
						<-businessVerifyBudget
					}
					requireReturnStatus(t, w, 403)
					if len(f.b.sessions) != 1 || len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" {
						t.Fatal("replayed uncertain response")
					}
					requireReturnStatus(t, f.call("GET", "/site/.happy-auth/login?ri="+ri, nil, nil), 410)
				}
				if f.hits.Load() != 0 {
					t.Fatal("POST invoked upstream")
				}
				return
			}
			at := int32(4)
			if mode == "final-revoke" {
				at = 6
			}
			reached, unblock, revoked := returnPostBarrier(t, f, at)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ri), nil) }()
			select {
			case <-reached:
			case <-time.After(5 * time.Second):
				t.Fatal("password/commit barrier not reached")
			}
			switch mode {
			case "same-ri":
				w := f.call("POST", "/site/.happy-auth/login", returnProof(second, ri), nil)
				requireReturnStatus(t, w, 303)
			case "publish":
				f.h.mu.RLock()
				routes := append([]httpRoute(nil), f.h.routes...)
				f.h.mu.RUnlock()
				routes = append(routes, returnRouteFixture("sibling", "app.business.test", "/other", "static"))
				f.h.publish(routes)
			case "revoke", "final-revoke":
				revoked.Store(true)
			case "close":
				f.b.close()
			}
			unblock()
			var w *httptest.ResponseRecorder
			select {
			case w = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("commit deadlock")
			}
			if w.Code == 303 || len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" || f.hits.Load() != 0 {
				t.Fatal("lost commit race granted authority", w.Code)
			}
			if mode == "revoke" || mode == "close" || mode == "final-revoke" {
				if w.Code != 503 || !hasVisitorKind(w, "locked") || !strings.Contains(w.Body.String(), `<p class="code">business_auth_locked</p>`) || w.Header().Get("Retry-After") != "" || strings.Contains(w.Body.String(), `id="auth-retry"`) {
					t.Fatalf("revocation must be locked, not retryable busy: status=%d locked=%v retry=%q", w.Code, hasVisitorKind(w, "locked"), w.Header().Get("Retry-After"))
				}
			}
			want := 0
			if mode == "same-ri" {
				want = 1
			}
			if len(f.b.sessions) != want {
				t.Fatal("lost race retained a new session")
			}
			if mode == "final-revoke" && len(f.b.returns) != 0 {
				t.Fatal("failed final check refilled consumed intent")
			}
		})
	}
}

func TestBusinessAuthReturnHTTPFinalCapacityAndRoot(t *testing.T) {
	for _, mode := range []string{"runtime-cap", "global-cap", "no-scope", "root-owner", "unavailable-root"} {
		t.Run(mode, func(t *testing.T) {
			f := newReturnHTTPFixture(t)
			ri := ""
			if mode == "runtime-cap" || mode == "global-cap" {
				ri = f.intent("/site/kept")
			}
			csrf := f.loginCSRF(ri, nil)
			switch mode {
			case "runtime-cap":
				// Fill with actual sessions and normal cancellation/timers, not nil sentinels.
				for i := 0; i < 128; i++ {
					key := sha256.Sum256([]byte(NewID()))
					ctx, cancel := context.WithCancel(f.b.ctx)
					s := &businessAuthSession{host: "app.business.test:443", expires: time.Now().Add(time.Minute), ctx: ctx, cancel: cancel}
					s.timer = time.AfterFunc(time.Minute, func() { f.b.removeSession(key) })
					f.b.sessions[key] = s
					businessSessionCount.Add(1)
				}
			case "global-cap":
				n := int64(4096) - businessSessionCount.Load()
				businessSessionCount.Add(n)
				defer businessSessionCount.Add(-n)
			case "root-owner", "unavailable-root":
				f.h.mu.RLock()
				routes := append([]httpRoute(nil), f.h.routes...)
				f.h.mu.RUnlock()
				routes[0].spec.Enabled = false
				routes[0].forward = nil
				auth := returnRouteFixture("auth-only", "app.business.test", "/site/.happy-auth", "static")
				auth.forward = f.h.routes[0].forward
				routes = append(routes, auth)
				f.h.publish(routes)
			}
			before := len(f.b.sessions)
			var w *httptest.ResponseRecorder
			if mode == "no-scope" {
				w = httptest.NewRecorder()
				f.b.serveAuth(w, f.request("POST", "/site/.happy-auth/login", returnProof(csrf, ri), nil), f.s)
			} else if mode == "unavailable-root" {
				w = f.call("GET", "/site/.happy-auth/login?ri=bad", nil, nil)
			} else {
				w = f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ri), nil)
			}
			requireReturnStatus(t, w, 503)
			if len(f.b.sessions) != before || len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" {
				t.Fatal("failed capacity/owner created authority")
			}
			if ri != "" && len(f.b.returns) != 1 {
				t.Fatal("quota failure consumed return")
			}
		})
	}
}

func TestBusinessAuthReturnHTTPRendererProtocol(t *testing.T) {
	// The real renderer supplies this finite model. Task4 owns native HTML/JS,
	// so inspect the model here rather than pretending its unbuilt forms exist.
	saved := businessAuthPages.page
	defer func() { businessAuthPages.page = saved }()
	businessAuthPages.page = template.Must(template.New("protocol").Parse(`{{.Kind}}|{{.TitleKey}}|{{.BodyKey}}|{{.Return.Token}}|{{.ReturnMessageKey}}|{{.CSRF}}|{{.ContinueCSRF}}|{{.Action}}|{{.ContinueAction}}|{{.LoginURL}}`))
	f := newReturnHTTPFixture(t)
	csrf := f.loginCSRFForModel("")
	w := f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ""), nil)
	requireReturnStatus(t, w, 303)
	cookie := w.Result().Cookies()[0]
	w = f.call("GET", "/site/document?secret=DO_NOT_RENDER", nil, nil)
	requireReturnStatus(t, w, 401)
	parts := strings.Split(w.Body.String(), "|")
	ri := parts[3]
	if len(ri) != 48 || parts[4] != "returnReady" || parts[5] != "" || strings.Contains(w.Body.String(), "DO_NOT_RENDER") {
		t.Fatal("required model leaked target or allocated challenge")
	}
	w = f.call("GET", "/site/.happy-auth/login?ri="+ri, nil, cookie)
	requireReturnStatus(t, w, 200)
	parts = strings.Split(w.Body.String(), "|")
	if parts[0] != "session" || parts[3] != ri || parts[5] == parts[6] || len(parts[6]) != 48 || strings.Contains(parts[7], "ri=") || strings.Contains(parts[8], "ri=") || !strings.Contains(parts[9], "ri="+ri) {
		t.Fatal("session POST/GET model contract", parts)
	}
	logout := f.b.challenges[sha256.Sum256([]byte(parts[5]))]
	cont := f.b.challenges[sha256.Sum256([]byte(parts[6]))]
	if logout.purpose != businessChallengeLogout || cont.purpose != businessChallengeContinue || logout.returnKey != cont.returnKey || logout.returnKey != sha256.Sum256([]byte(ri)) {
		t.Fatal("session GET purpose binding")
	}
	w = f.call("POST", "/site/.happy-auth/login", returnProof(parts[5], ri), cookie)
	requireReturnStatus(t, w, 403)
	w = f.call("POST", "/site/.happy-auth/logout", returnProof(parts[6], ri), cookie)
	requireReturnStatus(t, w, 403)
	if len(f.b.sessions) != 1 || len(f.b.returns) != 1 {
		t.Fatal("swapped forms changed authority")
	}
	for _, tc := range []struct{ kind, title, body string }{{"return-unavailable", "returnUnavailableTitle", "returnUnavailableBody"}, {"session-expired", "sessionExpiredTitle", "sessionExpiredBody"}} {
		w = httptest.NewRecorder()
		renderBusinessAuthPage(w, f.request("POST", "/site/.happy-auth/login", nil, nil), f.s, tc.kind, "business_auth_required", "", "", 401, businessAuthPreferences{}, businessReturnPage{Token: ri, State: businessReturnReady})
		parts = strings.Split(w.Body.String(), "|")
		if parts[1] != tc.title || parts[2] != tc.body {
			t.Fatal("non-explicit message key mapping", parts)
		}
		if tc.kind == "return-unavailable" && (parts[3] != "" || strings.Contains(parts[9], "ri=")) {
			t.Fatal("410 retained intent recovery")
		}
	}
}
func (f *returnHTTPFixture) loginCSRFForModel(ri string) string {
	f.t.Helper()
	w := f.call("GET", "/site/.happy-auth/login", nil, nil)
	requireReturnStatus(f.t, w, 200)
	parts := strings.Split(w.Body.String(), "|")
	if len(parts[5]) != 48 {
		f.t.Fatal("model login challenge")
	}
	return parts[5]
}

func TestBusinessAuthReturnSessionRevocationIsLocked(t *testing.T) {
	f := newReturnHTTPFixture(t)
	csrf := f.loginCSRF("", nil)
	w := f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ""), nil)
	requireReturnStatus(t, w, 303)
	cookie := w.Result().Cookies()[0]
	ri := f.intent("/site/unchanged")
	_, cont, ok := f.b.issueAuthChallenges(f.request("GET", "/site/.happy-auth/login", nil, cookie), f.s, businessReturnPage{Token: ri, State: businessReturnReady}, true)
	if !ok {
		t.Fatal("continue challenge")
	}
	var calls atomic.Int32
	f.b.live = func() bool { return calls.Add(1) < 4 }
	w = f.call("POST", "/site/.happy-auth/login", returnProof(cont, ri), cookie)
	requireReturnStatus(t, w, 503)
	if !hasVisitorKind(w, "locked") || len(w.Result().Cookies()) != 0 || len(f.b.returns) != 1 {
		t.Fatal("revocation misrepresented as renewable session expiry")
	}
}

func TestBusinessAuthReturnSessionCommitRechecksMembership(t *testing.T) {
	f := newReturnHTTPFixture(t)
	csrf := f.loginCSRF("", nil)
	w := f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ""), nil)
	requireReturnStatus(t, w, 303)
	cookie := w.Result().Cookies()[0]
	ri := f.intent("/site/unchanged")
	_, cont, ok := f.b.issueAuthChallenges(f.request("GET", "/site/.happy-auth/login", nil, cookie), f.s, businessReturnPage{Token: ri, State: businessReturnReady}, true)
	if !ok {
		t.Fatal("continue challenge")
	}
	reached, unblock, _ := returnPostBarrier(t, f, 6)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.call("POST", "/site/.happy-auth/login", returnProof(cont, ri), cookie) }()
	select {
	case <-reached:
	case <-time.After(5 * time.Second):
		t.Fatal("continue final barrier")
	}
	f.b.removeSession(sha256.Sum256([]byte(cookie.Value)))
	unblock()
	select {
	case w = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("continue deadlock")
	}
	requireReturnStatus(t, w, 401)
	if !hasVisitorKind(w, "session-expired") || len(f.b.sessions) != 0 || len(f.b.returns) != 1 || len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" {
		t.Fatal("continue committed a removed session")
	}
}

// A real POST must accept the proof initially, then cross its fixed deadline
// behind the final live-authority barrier. An expired proof is recoverable, not
// a site lock, and must precede stale intent/session decisions without grants.
func TestBusinessAuthReturnProofExpiresBeforeCommit(t *testing.T) {
	for _, mode := range []string{"login", "root-login", "continue", "revoked", "scope-revoked", "removed-return", "removed-session"} {
		t.Run(mode, func(t *testing.T) {
			f := newReturnHTTPFixture(t)
			var cookie *http.Cookie
			continuing := mode == "continue" || mode == "removed-session"
			if continuing {
				csrf := f.loginCSRF("", nil)
				w := f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ""), nil)
				requireReturnStatus(t, w, 303)
				cookie = w.Result().Cookies()[0]
			}
			ri := ""
			var intentExpiry time.Time
			if mode != "root-login" {
				ri = f.intent("/site/expiry?x=2&x=1")
				intentExpiry = f.b.returns[sha256.Sum256([]byte(ri))].expires
			}
			csrf := ""
			at := int32(5) // finishBusinessLogin, after real password verification.
			if ri == "" {
				at = 4
			} // Root login has no independent intent lookup.
			if continuing {
				var ok bool
				_, csrf, ok = f.b.issueAuthChallenges(f.request("GET", "/site/.happy-auth/login", nil, cookie), f.s, businessReturnPage{Token: ri, State: businessReturnReady}, true)
				if !ok {
					t.Fatal("continue challenge")
				}
				at = 6 // finishBusinessLogin, after currentSession revalidation.
			} else {
				csrf = f.loginCSRF(ri, nil)
			}
			proofKey := sha256.Sum256([]byte(csrf))
			deadline := time.Now().Add(time.Second)
			f.b.mu.Lock()
			proof := f.b.challenges[proofKey]
			proof.expires = deadline
			f.b.challenges[proofKey] = proof
			f.b.mu.Unlock()
			beforeSessions, beforeGlobal := len(f.b.sessions), businessSessionCount.Load()
			reached, unblock, revoked := returnPostBarrier(t, f, at)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ri), cookie) }()
			select {
			case <-reached:
			case <-time.After(5 * time.Second):
				t.Fatal("initial proof did not reach final commit barrier")
			}
			f.b.mu.Lock()
			_, remains := f.b.challenges[proofKey]
			f.b.mu.Unlock()
			if remains {
				t.Fatal("initial proof was not consumed")
			}
			// Wait for the actual proof deadline, never guess a verifier duration.
			timer := time.NewTimer(time.Until(deadline))
			<-timer.C
			if mode == "revoked" {
				revoked.Store(true)
			}
			if mode == "scope-revoked" {
				f.h.mu.RLock()
				routes := append([]httpRoute(nil), f.h.routes...)
				f.h.mu.RUnlock()
				routes = append(routes, returnRouteFixture("sibling", "app.business.test", "/other", "static"))
				f.h.publish(routes)
			}
			if mode == "removed-return" {
				f.b.mu.Lock()
				f.b.deleteReturnLocked(sha256.Sum256([]byte(ri)))
				f.b.armReturnTimerLocked()
				f.b.mu.Unlock()
			}
			if mode == "removed-session" {
				f.b.removeSession(sha256.Sum256([]byte(cookie.Value)))
				beforeSessions--
				beforeGlobal--
			}
			unblock()
			var w *httptest.ResponseRecorder
			select {
			case w = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("final commit deadlock")
			}
			want := 403
			if mode == "revoked" || mode == "scope-revoked" {
				want = 503
			}
			requireReturnStatus(t, w, want)
			if len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" || f.hits.Load() != 0 || len(f.b.sessions) != beforeSessions || businessSessionCount.Load() != beforeGlobal {
				t.Fatal("expiry failure allocated authority or invoked target")
			}
			if mode == "revoked" || mode == "scope-revoked" {
				if !hasVisitorKind(w, "locked") || strings.Contains(w.Body.String(), `id="auth-retry"`) {
					t.Fatal("revocation lost locked precedence")
				}
				return
			}
			if !hasVisitorKind(w, "forbidden") || !strings.Contains(w.Body.String(), `business_auth_forbidden`) || !strings.Contains(w.Body.String(), `id="auth-retry"`) {
				t.Fatal("proof expiry did not provide explicit fresh-form recovery")
			}
			if mode == "removed-return" {
				return
			}
			if ri != "" && (f.b.returns[sha256.Sum256([]byte(ri))].expires != intentExpiry || !strings.Contains(w.Body.String(), "ri="+ri)) {
				t.Fatal("proof expiry consumed/renewed the intent or lost validated retry")
			}
			f.b.live = nil
			requireReturnStatus(t, f.call("POST", "/site/.happy-auth/login", returnProof(csrf, ri), cookie), 403)
			if mode == "removed-session" {
				return
			}
			var retry string
			for _, node := range parseAuthPage(t, w.Body.String()) {
				if authAttr(node, "id") == "auth-retry" {
					retry = authAttr(node, "href")
				}
			}
			fresh := f.call("GET", retry, nil, cookie)
			requireReturnStatus(t, fresh, 200)
			freshCSRF := visitorCSRF(t, fresh)
			if freshCSRF == csrf {
				t.Fatal("fresh form revived consumed proof")
			}
			if ri != "" && f.b.returns[sha256.Sum256([]byte(ri))].expires != intentExpiry {
				t.Fatal("fresh GET extended intent TTL")
			}
		})
	}
}

// Scope loss with a still-valid proof keeps the existing return-unavailable
// decision. Only an expired proof needs the authority-vs-form-expiry split.
func TestBusinessAuthReturnFinalScopeExpiryPrecedence(t *testing.T) {
	for _, expired := range []bool{false, true} {
		name, wantCode, wantStatus := "valid-proof", "business_auth_return_unavailable", 410
		if expired {
			name, wantCode, wantStatus = "expired-proof", "business_auth_locked", 503
		}
		t.Run(name, func(t *testing.T) {
			b, s, h, r := returnRuntimeFixture(t, "static")
			// The fixture dispatch has ended. Keep its real captured route scope
			// in a fresh context for this isolated final-decision test.
			r = r.Clone(context.WithoutCancel(r.Context()))
			ret := b.mintReturn(r, s)
			csrf, _, ok := b.issueAuthChallenges(r, s, ret, false)
			if !ok || ret.State != businessReturnReady {
				t.Fatal("bound proof and return intent")
			}
			key := sha256.Sum256([]byte(ret.Token))
			proofKey := sha256.Sum256([]byte(csrf))
			b.mu.Lock()
			proof := b.challenges[proofKey]
			delete(b.challenges, proofKey)
			expiry := b.returns[key].expires
			b.mu.Unlock()
			if expired {
				proof.expires = time.Now().Add(-time.Second)
			}
			h.mu.RLock()
			routes := append([]httpRoute(nil), h.routes...)
			h.mu.RUnlock()
			h.publish(append(routes, returnRouteFixture("sibling", "app.business.test", "/other", "static")))
			before := businessSessionCount.Load()
			cookie, location, code, status := b.finishBusinessLogin(r, s, proof, ret, nil)
			if status != wantStatus || code != wantCode {
				t.Fatalf("final scope decision = %s/%d, want %s/%d", code, status, wantCode, wantStatus)
			}
			if cookie != nil || location != "" || len(b.sessions) != 0 || businessSessionCount.Load() != before || len(b.returns) != 1 || b.returns[key].expires != expiry {
				t.Fatal("failed scope decision changed authority or intent TTL")
			}
		})
	}
}

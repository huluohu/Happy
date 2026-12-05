package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// These tests catch URL normalization/query stripping, admission without a real
// selected route, quota eviction/leaks, renewed expiry, and stale timer callbacks.
func returnRuntimeFixture(t *testing.T, kind string) (*businessAuthRuntime, Spec, *sharedHTTPListener, *http.Request) {
	t.Helper()
	entry := returnRouteFixture("return-owner", "app.business.test", "/site", kind)
	b := newBusinessAuthRuntime(entry.spec, "visitor", identity.Verifier{}, nil)
	t.Cleanup(b.close)
	entry.forward.businessAuth.Store(b)
	h := &sharedHTTPListener{tlsEnabled: true}
	h.frontendTLS.Store(returnFrontendFixture(t))
	var selected *http.Request
	entry.forward.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { selected = r; w.WriteHeader(204) })}
	h.publish([]httpRoute{entry})
	r := returnRequest(t, "app.business.test", "/site/document?x=1")
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 || selected == nil {
		t.Fatalf("fixture dispatch = %d", w.Code)
	}
	return b, entry.spec, h, selected
}

func TestBusinessAuthReturnTarget(t *testing.T) {
	s := returnRouteFixture("owner", "app.business.test", "/site", "static").spec
	exact := "/site/a%20b%3Fc%23d.html?token=secret&x=2&x=1&q=a+b&q=a%20b&%6b=%252f"
	cases := []struct{ name, raw, want string }{
		{"escaped-query", exact, exact},
		{"escape-case", "/site/a%3fb%23c?q=%2f&Q=%2F", "/site/a%3fb%23c?q=%2f&Q=%2F"},
		{"empty-values", "/site/a?empty=&unknown&signature=a%2Fb%3D", "/site/a?empty=&unknown&signature=a%2Fb%3D"},
		{"force-query", "/site/a?", "/site/a?"},
		{"plain", "/site/a", "/site/a"},
		{"query-boundary", "/site/a?" + strings.Repeat("x", 1024), "/site/a?" + strings.Repeat("x", 1024)},
		{"query-over", "/site/a?" + strings.Repeat("x", 1025), ""},
		{"bad-percent", "/site/a?x=%zz", ""}, {"short-percent", "/site/a?x=%2", ""},
		{"semicolon", "/site/a?x=1;y=2", ""}, {"encoded-semicolon", "/site/a?x=%3B", "/site/a?x=%3B"},
		{"decoded-control", "/site/a?x=%0A", ""}, {"decoded-key-control", "/site/a?%7F=x", ""},
		{"unicode-control", "/site/a?x=%C2%85", ""},
		{"absolute", "https://app.business.test/site/a", ""}, {"network-path", "//evil/site/a", ""},
		{"encoded-slash", "/site/a%2fb", ""}, {"backslash", "/site/a%5Cb", ""},
		{"dot", "/site/%2e%2e/a", ""}, {"reserved", "/site/.happy-auth/login", ""},
		{"encoded-reserved", "/site/%2ehappy-auth/login", ""}, {"ambiguous-reserved", "/site/%252ehappy-auth/login", ""},
		{"other-mount", "/other/a", ""}, {"path-control", "/site/a%01b", ""},
		{"path-unicode-control", "/site/a%C2%85b", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.ParseRequestURI(tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			r := returnRequest(t, "app.business.test", "/site/a")
			r.URL = u
			got, ok := businessReturnTarget(r, s)
			if got != tc.want || ok != (tc.want != "") {
				t.Fatalf("target=%q ok=%v want=%q", got, ok, tc.want)
			}
		})
	}
	for _, name := range []string{"raw-mismatch", "raw-invalid", "raw-literal-query", "raw-literal-fragment", "raw-control", "query-raw-control", "query-raw-del", "query-raw-unicode", "query-hash", "query-backslash", "userinfo", "host", "fragment", "raw-fragment", "opaque", "empty", "host-over", "decoded-over", "escaped-over"} {
		t.Run(name, func(t *testing.T) {
			r := returnRequest(t, "app.business.test", "/site/a")
			switch name {
			case "raw-mismatch":
				r.URL.RawPath = "/site/b"
			case "raw-invalid":
				r.URL.RawPath = "/site/%zz"
			case "raw-literal-query":
				r.URL.Path = "/site/a?b"
				r.URL.RawPath = r.URL.Path
			case "raw-literal-fragment":
				r.URL.Path = "/site/a#b"
				r.URL.RawPath = r.URL.Path
			case "raw-control":
				r.URL.Path = "/site/a\tb"
				r.URL.RawPath = r.URL.Path
			case "query-raw-control":
				r.URL.RawQuery = "x=\r"
			case "query-raw-del":
				r.URL.RawQuery = "x=\x7f"
			case "query-raw-unicode":
				r.URL.RawQuery = "x=你好"
			case "query-hash":
				r.URL.RawQuery = "x=#x"
			case "query-backslash":
				r.URL.RawQuery = "x=\\x"
			case "userinfo":
				r.URL.User = url.User("visitor")
			case "host":
				r.URL.Host = "app.business.test"
			case "fragment":
				r.URL.Fragment = "secret"
			case "raw-fragment":
				r.URL.RawFragment = "secret"
			case "opaque":
				r.URL.Opaque = "/site/a"
			case "empty":
				r.URL.Path = ""
			case "host-over":
				r.Host = strings.Repeat("a", 513)
			case "decoded-over":
				r.URL.Path = "/site/" + strings.Repeat("a", 2043)
			case "escaped-over":
				r.URL.Path = "/site/" + strings.Repeat("?", 2042)
				r.URL.RawPath = "/site/" + strings.Repeat("%3F", 2042) + "x"
			}
			if got, ok := businessReturnTarget(r, s); ok || got != "" {
				t.Fatalf("unsafe target accepted: %q", got)
			}
		})
	}
	r := returnRequest(t, "app.business.test", "/site/a%20b%3Fc%23d")
	s.Kind = "http"
	if got, ok := businessReturnTarget(r, s); ok || got != "" {
		t.Fatalf("proxy accepted static-only path: %q", got)
	}
}

type returnPanicBody struct{}

func (returnPanicBody) Read([]byte) (int, error) { panic("return eligibility read body") }
func (returnPanicBody) Close() error             { return nil }

func TestBusinessAuthReturnEligible(t *testing.T) {
	b, s, h, base := returnRuntimeFixture(t, "static")
	cases := []struct {
		name   string
		change func(*http.Request)
		want   bool
	}{
		{"legacy", func(r *http.Request) {}, true},
		{"navigation", func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
		}, true},
		{"no-body", func(r *http.Request) { r.Body = http.NoBody }, true},
		{"nil-body", func(r *http.Request) { r.Body = nil }, true},
		{"post", func(r *http.Request) { r.Method = "POST" }, false}, {"head", func(r *http.Request) { r.Method = "HEAD" }, false},
		{"json", func(r *http.Request) { r.Header.Set("Accept", "application/json") }, false}, {"wildcard", func(r *http.Request) { r.Header.Set("Accept", "*/*") }, false},
		{"zero-html", func(r *http.Request) { r.Header.Set("Accept", "text/html;q=0") }, false},
		{"invalid-html", func(r *http.Request) { r.Header.Set("Accept", "text/html;q=NaN") }, false},
		{"authorization", func(r *http.Request) { r.Header.Set("Authorization", "Basic abc") }, false},
		{"empty-authorization", func(r *http.Request) { r.Header["Authorization"] = []string{""} }, false},
		{"nil-authorization", func(r *http.Request) { r.Header["Authorization"] = nil }, false},
		{"length", func(r *http.Request) { r.ContentLength = 1 }, false}, {"unknown-length", func(r *http.Request) { r.ContentLength = -1 }, false},
		{"body", func(r *http.Request) { r.Body = returnPanicBody{} }, false},
		{"transfer", func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, false},
		{"transfer-header", func(r *http.Request) { r.Header.Set("Transfer-Encoding", "chunked") }, false},
		{"upgrade", func(r *http.Request) { r.Header.Set("Upgrade", "websocket") }, false},
		{"connection-upgrade", func(r *http.Request) { r.Header.Add("Connection", "keep-alive"); r.Header.Add("Connection", "Upgrade") }, false},
		{"mode-only", func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") }, false},
		{"dest-only", func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "document") }, false},
		{"empty-mode", func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "") }, false},
		{"duplicate-mode", func(r *http.Request) {
			r.Header["Sec-Fetch-Mode"] = []string{"navigate", "navigate"}
			r.Header.Set("Sec-Fetch-Dest", "document")
		}, false},
		{"duplicate-dest", func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.Header["Sec-Fetch-Dest"] = []string{"document", "document"}
		}, false},
		{"fetch", func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "cors"); r.Header.Set("Sec-Fetch-Dest", "empty") }, false},
		{"comma-mode", func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Mode", "navigate, navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
		}, false},
		{"prefetch", func(r *http.Request) { r.Header.Set("Purpose", "prefetch") }, false},
		{"sec-prefetch", func(r *http.Request) {
			r.Header.Add("Sec-Purpose", "navigate")
			r.Header.Add("Sec-Purpose", "PREFETCH;prerender")
		}, false},
		{"prerender", func(r *http.Request) { r.Header.Set("Purpose", "prerender") }, false},
		{"no-scope", func(r *http.Request) { *r = *r.WithContext(context.Background()) }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := base.Clone(base.Context())
			tc.change(r)
			if got := businessReturnEligible(r); got != tc.want {
				t.Fatalf("eligible=%v want %v", got, tc.want)
			}
			if tc.want {
				return
			}
			count := businessReturnCount.Load()
			page := b.mintReturn(r, s)
			if page.Token != "" || len(b.returns) != 0 || len(b.sessions) != 0 || len(b.challenges) != 0 || len(b.rates) != 0 || businessReturnCount.Load() != count {
				t.Fatal("rejected navigation allocated state")
			}
			// Exercise the actual existing gate: denied requests never reach upstream,
			// never read a body, and do not create authentication cookies or challenges.
			upstream := 0
			h.routes[0].forward.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, release, ok := b.gate(w, r, s); ok {
					defer release()
					upstream++
				}
			})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if upstream != 0 || len(w.Result().Cookies()) != 0 || len(b.sessions) != 0 || len(b.challenges) != 0 {
				t.Fatal("rejection had authentication or upstream side effects")
			}
		})
	}
}

func TestBusinessAuthReturnBoundsAndExpiry(t *testing.T) {
	baseline := businessReturnCount.Load()
	sessionBaseline := businessSessionCount.Load()
	t.Cleanup(func() {
		if got := businessReturnCount.Load(); got != baseline {
			t.Errorf("global leaked: %d want %d", got, baseline)
		}
	})
	b, s, _, r := returnRuntimeFixture(t, "static")
	first := b.mintReturn(r, s)
	if first.State != businessReturnReady || len(first.Token) != 48 {
		t.Fatalf("first mint: %+v", first)
	}
	key := sha256.Sum256([]byte(first.Token))
	original := b.returns[key]
	if d := time.Until(original.expires); d > 5*time.Minute || d < 5*time.Minute-time.Second {
		t.Fatalf("TTL = %v", d)
	}
	if page, ok := b.lookupReturn(r, first.Token); !ok || page != first || b.returns[key].expires != original.expires {
		t.Fatal("lookup renewed or lost intent")
	}
	for i := 1; i < 8; i++ {
		r.RemoteAddr = fmt.Sprintf("127.0.0.1:%d", 20000+i)
		if b.mintReturn(r, s).State != businessReturnReady {
			t.Fatal("source filled too soon")
		}
	}
	if b.mintReturn(r, s).State != businessReturnUnavailable || len(b.returns) != 8 {
		t.Fatal("source quota exceeded or evicted")
	}
	for i := 8; i < 128; i++ {
		r.RemoteAddr = fmt.Sprintf("127.0.0.%d:12345", i/8+1)
		if b.mintReturn(r, s).State != businessReturnReady {
			t.Fatalf("runtime filled at %d", i)
		}
	}
	r.RemoteAddr = "127.0.0.99:12345"
	if b.mintReturn(r, s).State != businessReturnUnavailable || len(b.returns) != 128 || b.returns[key] != original {
		t.Fatal("runtime quota exceeded/evicted")
	}
	if len(b.rates) != 0 || businessSessionCount.Load() != sessionBaseline {
		t.Fatal("return quota touched authentication quotas")
	}
	b.mu.Lock()
	expired := b.returns[key]
	expired.expires = time.Now().Add(-time.Second)
	b.returns[key] = expired
	b.mu.Unlock()
	if page, ok := b.lookupReturn(r, first.Token); ok || page.Token != "" {
		t.Fatal("expired return usable")
	}
	if len(b.returns) != 127 || businessReturnCount.Load() != baseline+127 {
		t.Fatal("expiry quota not reclaimed")
	}
	b.close()
	b.close()
	if businessReturnCount.Load() != baseline || b.returnTimer != nil || len(b.returns) != 0 {
		t.Fatal("close leaked resources")
	}
}

func TestBusinessAuthReturnBoundsGlobalRace(t *testing.T) {
	baseline := businessReturnCount.Load()
	// Reserve unrelated slots rather than mint thousands of test pages. The real
	// runtimes must atomically contend for the final global slot without eviction.
	businessReturnCount.Store(4095)
	t.Cleanup(func() {
		if got := businessReturnCount.Load(); got != 4095 {
			t.Errorf("global release=%d want 4095", got)
		}
		businessReturnCount.Store(baseline)
	})
	b1, s1, _, r1 := returnRuntimeFixture(t, "static")
	b2, s2, _, r2 := returnRuntimeFixture(t, "static")
	start := make(chan struct{})
	out := make(chan businessReturnPage, 2)
	go func() { <-start; out <- b1.mintReturn(r1, s1) }()
	go func() { <-start; out <- b2.mintReturn(r2, s2) }()
	close(start)
	p1, p2 := <-out, <-out
	ready := 0
	for _, p := range []businessReturnPage{p1, p2} {
		if p.State == businessReturnReady {
			ready++
		} else if p.State != businessReturnUnavailable {
			t.Fatal("unexpected result")
		}
	}
	if ready != 1 || businessReturnCount.Load() != 4096 {
		t.Fatalf("global quota: ready=%d count=%d", ready, businessReturnCount.Load())
	}
}

func TestBusinessAuthReturnBoundsInvalidSourceAndOwner(t *testing.T) {
	for _, name := range []string{"bad-address", "not-ip", "source-denied", "wrong-spec", "closed", "cancelled", "no-tls", "basic", "no-auth", "stale-scope", "other-owner", "login-shadowed", "not-live"} {
		t.Run(name, func(t *testing.T) {
			b, s, h, r := returnRuntimeFixture(t, "static")
			switch name {
			case "bad-address":
				r.RemoteAddr = "127.0.0.1"
			case "not-ip":
				r.RemoteAddr = "some-host:1234"
			case "source-denied":
				h.routes[0].allow = func(_ net.Addr) bool { return false }
			case "wrong-spec":
				s.Name = "other"
			case "closed":
				b.close()
			case "cancelled":
				b.cancel()
			case "no-tls":
				r.TLS = nil
			case "basic":
				s.HTTPAuth = &BusinessAuthPolicy{Mode: "basic"}
			case "no-auth":
				s.HTTPAuth = nil
			case "stale-scope":
				h.returnRevision++
			case "other-owner":
				other := returnRouteFixture("other", "app.business.test", "/site/document", "static")
				h.publish(append(h.routes, other))
			case "login-shadowed":
				other := returnRouteFixture("other", "app.business.test", "/site/.happy-auth", "static")
				other.spec.Enabled = false
				other.forward = nil
				h.publish(append(h.routes, other))
				scope, _ := businessReturnScopeFrom(r)
				scope.revision = h.returnRevision
				r = r.WithContext(context.WithValue(r.Context(), businessReturnScopeKey{}, scope))
			case "not-live":
				b.live = func() bool { return false }
			}
			if page := b.mintReturn(r, s); page.State != businessReturnUnavailable || page.Token != "" || len(b.returns) != 0 {
				t.Fatalf("unsafe mint: %+v", page)
			}
		})
	}
}

func TestBusinessAuthReturnDoesNotRetainRequest(t *testing.T) {
	b, s, _, r := returnRuntimeFixture(t, "static")
	largePath := "/site/document" + strings.Repeat("private", 1<<18)
	largeHost := "app.business.test:443" + strings.Repeat("private", 1<<18)
	r.URL.Path = largePath[:14]
	r.URL.RawQuery = ""
	r.Host = largeHost[:len("app.business.test:443")]
	p := b.mintReturn(r, s)
	if p.State != businessReturnReady {
		t.Fatal("bounded slices refused")
	}
	entry := b.returns[sha256.Sum256([]byte(p.Token))]
	if unsafe.StringData(entry.target) == unsafe.StringData(r.URL.Path) || unsafe.StringData(entry.host) == unsafe.StringData(r.Host) {
		t.Fatal("entry retains large request backing")
	}
	want := map[string]bool{"binding": true, "scope": true, "host": true, "target": true, "source": true, "expires": true}
	typ := reflect.TypeOf(entry)
	if typ.NumField() != len(want) {
		t.Fatal("intent retains additional data")
	}
	for i := 0; i < typ.NumField(); i++ {
		if !want[typ.Field(i).Name] {
			t.Fatal("unexpected retained field")
		}
	}
	r.URL.Path = "/site/changed"
	r.Host = "changed.test"
	r.Header.Set("Secret", "changed")
	if entry.target != "/site/document" || entry.host != "app.business.test:443" {
		t.Fatal("request mutated retained intent")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{p.Token, "/site/document", "app.business.test", "private"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("public JSON exposes return data")
		}
	}
	raw, err = json.Marshal(ConfigSnapshot{Services: []Spec{s}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), p.Token) || strings.Contains(string(raw), "/site/document") {
		t.Fatal("persistent snapshot exposes intent")
	}
}

func TestBusinessAuthReturnTimerQueueRace(t *testing.T) {
	baseline := businessReturnCount.Load()
	b, s, _, r := returnRuntimeFixture(t, "static")
	p := b.mintReturn(r, s)
	key := sha256.Sum256([]byte(p.Token))
	b.mu.Lock()
	oldGeneration := b.returnTimerGeneration
	queued, done := make(chan struct{}), make(chan struct{})
	go func() { close(queued); b.expireReturns(oldGeneration); close(done) }()
	<-queued
	// A queued old callback must not prune even a now-expired entry once a new
	// timer generation owns the map. This forces the harmful interleaving.
	entry := b.returns[key]
	entry.expires = time.Now().Add(time.Minute)
	b.returns[key] = entry
	b.armReturnTimerLocked()
	b.returnTimer.Stop()
	current, gen := b.returnTimer, b.returnTimerGeneration
	entry.expires = time.Now().Add(-time.Second)
	b.returns[key] = entry
	b.mu.Unlock()
	<-done
	b.mu.Lock()
	changed := len(b.returns) != 1 || b.returnTimer != current || b.returnTimerGeneration != gen || businessReturnCount.Load() != baseline+1
	b.mu.Unlock()
	if changed {
		t.Fatal("stale callback changed current timer/map/count")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; b.expireReturns(gen) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); <-start; b.close() }()
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		b.mu.Lock()
		b.deleteReturnLocked(key)
		b.armReturnTimerLocked()
		b.mu.Unlock()
	}()
	close(start)
	wg.Wait()
	if businessReturnCount.Load() != baseline || len(b.returns) != 0 || b.returnTimer != nil {
		t.Fatal("expire/delete/close race leaked or resurrected timer")
	}
	b.expireReturns(gen)
	if b.returnTimer != nil || businessReturnCount.Load() != baseline {
		t.Fatal("post-close callback resurrected state")
	}
}

func TestBusinessAuthReturnExpiryKeepsLogoutChallenge(t *testing.T) {
	b, s, _, r := returnRuntimeFixture(t, "static")
	p := b.mintReturn(r, s)
	key := sha256.Sum256([]byte(p.Token))
	challengeKey := sha256.Sum256([]byte("logout challenge"))
	challenge := businessAuthChallenge{host: r.Host, expires: time.Now().Add(time.Minute), purpose: businessChallengeLogout, returnKey: key}
	b.mu.Lock()
	b.challenges[challengeKey] = challenge
	entry := b.returns[key]
	entry.expires = time.Now().Add(-time.Second)
	b.returns[key] = entry
	b.pruneReturnsLocked(time.Now())
	b.armReturnTimerLocked()
	b.mu.Unlock()
	if len(b.returns) != 0 || b.challenges[challengeKey] != challenge || b.returnTimer != nil {
		t.Fatal("expiry removed usable challenge or kept intent")
	}
}

// Expired entries must be reclaimed during a same-listener lookup even when the
// requested token is absent. This cannot revoke any still-valid foreign entry.
func TestBusinessAuthReturnLookupPrunesExpiredOnMiss(t *testing.T) {
	b, s, _, r := returnRuntimeFixture(t, "static")
	p := b.mintReturn(r, s)
	key := sha256.Sum256([]byte(p.Token))
	b.mu.Lock()
	b.returnTimer.Stop()
	entry := b.returns[key]
	entry.expires = time.Now().Add(-time.Second)
	b.returns[key] = entry
	b.mu.Unlock()
	if page, ok := b.lookupReturn(r, strings.Repeat("0", 48)); ok || page.Token != "" {
		t.Fatal("unknown token resolved")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.returns) != 0 || b.returnTimer != nil {
		t.Fatal("lookup miss retained expired intent")
	}
}

func TestBusinessAuthReturnLookupBindingAndOwnership(t *testing.T) {
	cases := []struct {
		name   string
		remove bool
	}{
		{"bad-token", false}, {"uppercase-token", false}, {"missing-token", false}, {"cross-host", false}, {"cross-listener", false}, {"cross-runtime", false}, {"no-scope", false}, {"forged-request-scope", false},
		{"revision", true}, {"binding", true}, {"frontend", true}, {"provider-revoked", true}, {"closed-listener", true}, {"source-denied", true}, {"replacement-runtime", true}, {"login-shadowed", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, s, h, r := returnRuntimeFixture(t, "static")
			p := b.mintReturn(r, s)
			key := sha256.Sum256([]byte(p.Token))
			if p.State != businessReturnReady {
				t.Fatal("mint failed")
			}
			lookup := r.Clone(r.Context())
			token := p.Token
			runtime := b
			switch tc.name {
			case "bad-token":
				token = strings.Repeat("z", 48)
			case "uppercase-token":
				token = strings.Repeat("A", 48)
			case "missing-token":
				token = ""
			case "cross-host":
				lookup.Host = "other.business.test:443"
			case "cross-listener":
				scope, _ := businessReturnScopeFrom(r)
				scope.listener = &sharedHTTPListener{}
				lookup = lookup.WithContext(context.WithValue(r.Context(), businessReturnScopeKey{}, scope))
			case "cross-runtime":
				runtime = newBusinessAuthRuntime(s, "visitor", identity.Verifier{}, nil)
				defer runtime.close()
			case "no-scope":
				lookup = lookup.WithContext(context.Background())
			case "forged-request-scope":
				scope, _ := businessReturnScopeFrom(r)
				scope.forward = &forward{}
				lookup = lookup.WithContext(context.WithValue(r.Context(), businessReturnScopeKey{}, scope))
			case "revision":
				h.returnRevision++
			case "binding":
				b.binding.generation = "replacement"
			case "frontend":
				replacement := *h.frontendTLS.Load()
				h.frontendTLS.Store(&replacement)
			case "provider-revoked":
				frontend := h.frontendTLS.Load()
				if err := frontend.provider.lock(frontend.policy.MaterialID); err != nil {
					t.Fatal(err)
				}
			case "closed-listener":
				h.closed = true
			case "source-denied":
				h.routes[0].allow = func(net.Addr) bool { return false }
			case "replacement-runtime":
				h.routes[0].forward.businessAuth.Store(&businessAuthRuntime{})
			case "login-shadowed":
				other := returnRouteFixture("other", "app.business.test", "/site/.happy-auth", "static")
				h.publish(append(h.routes, other))
			}
			if got, ok := runtime.lookupReturn(lookup, token); ok || got.Token != "" || got.State != businessReturnUnavailable {
				t.Fatalf("unsafe lookup: %+v %v", got, ok)
			}
			b.mu.Lock()
			_, exists := b.returns[key]
			b.mu.Unlock()
			if exists == tc.remove {
				t.Fatalf("intent retained=%v want %v", exists, !tc.remove)
			}
			if !tc.remove {
				if got, ok := b.lookupReturn(r, p.Token); !ok || got != p {
					t.Fatal("foreign lookup destroyed original intent")
				}
			}
		})
	}
}

func TestBusinessAuthReturnLockOrderAndCloseBarrier(t *testing.T) {
	b, s, h, r := returnRuntimeFixture(t, "static")
	calls := 0
	b.live = func() bool {
		// TryLock fails immediately rather than deadlocking if valid moves under h/b.
		if !h.mu.TryLock() {
			t.Error("live called while listener locked")
			return false
		}
		h.mu.Unlock()
		if !b.mu.TryLock() {
			t.Error("live called while runtime locked")
			return false
		}
		b.mu.Unlock()
		calls++
		return true
	}
	p := b.mintReturn(r, s)
	if p.State != businessReturnReady {
		t.Fatal("mint failed")
	}
	if _, ok := b.lookupReturn(r, p.Token); !ok || calls != 2 {
		t.Fatal("lookup skipped unlocked validity check")
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan businessReturnPage, 1)
	b.live = func() bool { close(entered); <-release; return true }
	go func() { done <- b.mintReturn(r, s) }()
	<-entered
	b.close()
	close(release)
	if got := <-done; got.State != businessReturnUnavailable || got.Token != "" || len(b.returns) != 0 {
		t.Fatal("mint resurrected closed runtime")
	}
}

func TestBusinessAuthReturnTimerExpiresIdleEntries(t *testing.T) {
	baseline := businessReturnCount.Load()
	b, s, _, r := returnRuntimeFixture(t, "static")
	p1 := b.mintReturn(r, s)
	p2 := b.mintReturn(r, s)
	k1, k2 := sha256.Sum256([]byte(p1.Token)), sha256.Sum256([]byte(p2.Token))
	b.mu.Lock()
	e1, e2 := b.returns[k1], b.returns[k2]
	e1.expires = time.Now().Add(-time.Second)
	e2.expires = time.Now().Add(time.Minute)
	b.returns[k1], b.returns[k2] = e1, e2
	b.armReturnTimerLocked()
	b.mu.Unlock()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		b.mu.Lock()
		_, old := b.returns[k1]
		_, later := b.returns[k2]
		timer := b.returnTimer
		b.mu.Unlock()
		if !old {
			if !later || timer == nil || businessReturnCount.Load() != baseline+1 {
				t.Fatal("timer did not retain later entry and rearm")
			}
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("idle expiry timer never fired")
		case <-tick.C:
		}
	}
	b.close()
	if businessReturnCount.Load() != baseline {
		t.Fatal("timer/close quota leak")
	}
}

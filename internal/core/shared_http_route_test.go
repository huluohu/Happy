package core

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A real staged/activated provider keeps nil-provider fallback out of these tests.
func returnFrontendFixture(t *testing.T) *frontendTLSRuntime {
	t.Helper()
	cert, key := frontendSyntheticMaterial(t)
	provider, err := newFrontendTLSProvider()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.close)
	policy := frontendTLSPolicy{MaterialOwner: "return-test", Certificate: "return-cert", MaterialRevision: 1}
	material, err := provider.stage(policy.materialBinding(), cert, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	policy.MaterialID = material.ID
	if err := provider.activate(material.ID, policy.materialBinding(), time.Now()); err != nil {
		t.Fatal(err)
	}
	runtime := &frontendTLSRuntime{policy: policy, provider: provider, expires: material.Expires}
	if !runtime.live(time.Now()) {
		t.Fatal("provider-backed frontend is not live")
	}
	return runtime
}

func returnRouteFixture(name, host, prefix, kind string) httpRoute {
	s := Spec{Name: name, Kind: kind, Listen: "127.0.0.1:443", HTTPHost: host + ":443", HTTPPathPrefix: prefix, Enabled: true, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
	f := &forward{spec: s}
	f.businessAuth.Store(&businessAuthRuntime{ctx: context.Background(), live: func() bool { panic("return ownership must not call business live under h.mu") }})
	return httpRoute{spec: s, forward: f}
}

func returnRequest(t *testing.T, host, target string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Host = host + ":443"
	r.TLS = &tls.ConnectionState{ServerName: host}
	r.RemoteAddr = "127.0.0.1:23456"
	return r
}

// Wrong host rank, prefix fallback, or use of a second approximate router breaks
// both the independently expected dispatch result and return-owner result.
func TestSharedHTTPReturnScopeTracksActualOwner(t *testing.T) {
	root := returnRouteFixture("root", "app.business.test", "/", "http")
	leaf := returnRouteFixture("leaf", "app.business.test", "/app", "http")
	stopped := returnRouteFixture("stopped", "app.business.test", "/app/private", "http")
	stopped.spec.Enabled, stopped.forward = false, nil
	wildcard := returnRouteFixture("wildcard", "*.business.test", "/app/deeper", "http")
	static := returnRouteFixture("static", "app.business.test", "/site", "static")
	cases := []struct {
		name, host, target, want string
		routes                   []httpRoute
		status                   int
	}{
		{"longest", "app.business.test", "/app/x", "leaf", []httpRoute{root, leaf}, 200},
		{"segment-boundary", "app.business.test", "/application", "root", []httpRoute{root, leaf}, 200},
		{"disabled-reservation", "app.business.test", "/app/private/x", "", []httpRoute{root, leaf, stopped}, 503},
		{"exact-before-longer-wildcard", "app.business.test", "/app/deeper/x", "root", []httpRoute{wildcard, root}, 200},
		{"wildcard-owner", "other.business.test", "/app/deeper/x", "wildcard", []httpRoute{wildcard, root}, 200},
		{"root", "app.business.test", "/", "root", []httpRoute{root, leaf}, 200},
		{"singleton", "app.business.test", "/app/x", "leaf", []httpRoute{leaf}, 200},
		{"singleton-wrong-host", "other.business.test", "/app/x", "", []httpRoute{leaf}, 421},
		{"singleton-wrong-path", "app.business.test", "/other", "", []httpRoute{leaf}, 404},
		{"static-escaped-name", "app.business.test", "/site/a%20b%3Fc%23d", "static", []httpRoute{root, static}, 200},
		{"proxy-encoded-separator", "app.business.test", "/app/a%2fb", "", []httpRoute{root, leaf}, 400},
		{"proxy-escaped-space", "app.business.test", "/app/a%20b", "", []httpRoute{root, leaf}, 400},
		{"static-encoded-separator", "app.business.test", "/site/a%2fb", "", []httpRoute{root, static}, 400},
	}
	frontend := returnFrontendFixture(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &sharedHTTPListener{tlsEnabled: true}
			h.frontendTLS.Store(frontend)
			var gotScope businessReturnScope
			var gotOwner string
			var gotForward *forward
			for _, entry := range tc.routes {
				if entry.forward == nil {
					continue
				}
				entry.forward.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					validate := validateProxyRequest
					if entry.spec.Kind == "static" {
						validate = validateStaticRequest
					}
					if code, status := validate(entry.spec, httpRouteAuthority(entry.spec), r); status != 0 {
						http.Error(w, code, status)
						return
					}
					var ok bool
					gotScope, ok = businessReturnScopeFrom(r)
					if !ok {
						t.Error("selected request has no return scope")
					}
					gotOwner = entry.spec.Name
					gotForward = entry.forward
					w.WriteHeader(200)
				})}
			}
			h.publish(append([]httpRoute(nil), tc.routes...))
			r := returnRequest(t, tc.host, tc.target)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || gotOwner != tc.want {
				t.Fatalf("dispatch: status=%d owner=%q, want %d %q: %s", w.Code, gotOwner, tc.status, tc.want, w.Body.String())
			}
			h.mu.RLock()
			defer h.mu.RUnlock()
			for _, entry := range h.routes {
				if entry.forward == nil {
					continue
				}
				scope := businessReturnScope{listener: h, forward: entry.forward, frontend: frontend, revision: h.returnRevision}
				got := h.returnOwnerLocked(r, entry.forward.businessAuth.Load(), scope, tc.target)
				if want := tc.want == entry.spec.Name; got != want {
					t.Errorf("return owner %s = %v, want %v", entry.spec.Name, got, want)
				}
			}
			if tc.want != "" && (gotScope.listener != h || gotScope.forward != gotForward || gotScope.frontend != frontend || gotScope.revision != h.returnRevision) {
				t.Fatal("scope not bound to actual dispatch")
			}
			if tc.want != "" && !h.returnOwnerLocked(r, gotForward.businessAuth.Load(), gotScope, tc.target) {
				t.Fatal("actual captured dispatch scope cannot verify its target")
			}
		})
	}
}

// Reordering and equivalent publications must not revoke a navigation, whereas
// every complete Spec or forward identity change must revoke its old scope.
func TestSharedHTTPReturnRevision(t *testing.T) {
	a := returnRouteFixture("alpha", "app.business.test", "/", "http")
	b := returnRouteFixture("bravo", "other.business.test", "/", "http")
	mutations := []struct {
		name   string
		change func(*httpRoute)
	}{
		{"name", func(r *httpRoute) { r.spec.Name = "changed" }},
		{"kind", func(r *httpRoute) { r.spec.Kind = "static" }},
		{"host", func(r *httpRoute) { r.spec.HTTPHost = "new.test:443" }},
		{"path", func(r *httpRoute) { r.spec.HTTPPathPrefix = "/new" }},
		{"enabled", func(r *httpRoute) { r.spec.Enabled = false }},
		{"full-spec", func(r *httpRoute) { r.spec.HTTPPreserveHost = true }},
		{"nested-spec", func(r *httpRoute) {
			r.spec.HTTPTransfer = &HTTPTransferPolicy{Version: "bounded-v1", TotalSeconds: 123, UploadSeconds: 10, ResponseHeaderSeconds: 10}
		}},
		{"forward", func(r *httpRoute) { r.forward = &forward{} }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			h := &sharedHTTPListener{}
			h.publish([]httpRoute{a, b})
			revision, generation := h.returnRevision, h.routeGeneration.Load()
			h.publish([]httpRoute{b, a})
			if h.returnRevision != revision {
				t.Fatal("equivalent reorder invalidated return scope")
			}
			changed := a
			tc.change(&changed)
			if sameHTTPReturnRoutes([]httpRoute{a, b}, []httpRoute{b, changed}) {
				t.Fatal("changed route compares equal")
			}
			h.publish([]httpRoute{changed, b})
			if h.returnRevision != revision+1 {
				t.Fatalf("revision=%d want %d", h.returnRevision, revision+1)
			}
			if h.routeGeneration.Load() != generation {
				t.Fatal("non-wildcard change altered transfer generation")
			}
			for _, entry := range h.routes {
				if entry.returnRevision != h.returnRevision {
					t.Fatal("route missing revision snapshot")
				}
			}
		})
	}
	h := &sharedHTTPListener{}
	wildcard := returnRouteFixture("wild", "*.business.test", "/", "http")
	h.publish([]httpRoute{wildcard})
	oldRevision, oldGeneration := h.returnRevision, h.routeGeneration.Load()
	h.publish([]httpRoute{wildcard, a})
	if h.returnRevision != oldRevision+1 || h.routeGeneration.Load() != oldGeneration+1 {
		t.Fatal("wildcard shape generations not maintained")
	}
	oldRevision, oldGeneration = h.returnRevision, h.routeGeneration.Load()
	a.spec.Enabled = false
	h.publish([]httpRoute{a, wildcard})
	if h.returnRevision != oldRevision+1 || h.routeGeneration.Load() != oldGeneration {
		t.Fatal("enable change modified old wildcard generation semantics")
	}
}

func TestSharedHTTPReturnOwnerRejectsStaleScope(t *testing.T) {
	for _, name := range []string{"listener", "revision", "forward", "runtime", "frontend", "missing-frontend", "revoked-frontend", "closed", "source", "ambiguous", "absolute", "cross-owner", "bad-host"} {
		t.Run(name, func(t *testing.T) {
			frontend := returnFrontendFixture(t)
			h := &sharedHTTPListener{}
			h.frontendTLS.Store(frontend)
			entry := returnRouteFixture("owner", "app.business.test", "/app", "http")
			other := returnRouteFixture("other", "app.business.test", "/other", "http")
			h.publish([]httpRoute{entry, other})
			scope := businessReturnScope{listener: h, forward: entry.forward, frontend: frontend, revision: h.returnRevision}
			r := returnRequest(t, "app.business.test", "/app/.happy-auth/login")
			// The destination is a GET even when checked from a login POST.
			r.Method = http.MethodPost
			target, b := "/app/doc", entry.forward.businessAuth.Load()
			h.mu.RLock()
			valid := h.returnOwnerLocked(r, b, scope, target)
			h.mu.RUnlock()
			if !valid {
				t.Fatal("fresh owned target refused")
			}
			switch name {
			case "listener":
				scope.listener = &sharedHTTPListener{}
			case "revision":
				scope.revision++
			case "forward":
				scope.forward = other.forward
			case "runtime":
				entry.forward.businessAuth.Store(&businessAuthRuntime{})
			case "frontend":
				replacement := *frontend
				h.frontendTLS.Store(&replacement)
			case "missing-frontend":
				h.frontendTLS.Store(nil)
			case "revoked-frontend":
				if err := frontend.provider.lock(frontend.policy.MaterialID); err != nil {
					t.Fatal(err)
				}
			case "closed":
				h.closed = true
			case "source":
				for i := range h.routes {
					if h.routes[i].forward == entry.forward {
						h.routes[i].allow = func(peer net.Addr) bool { return peer.String() != r.RemoteAddr }
					}
				}
			case "ambiguous":
				target = "/app/%252ehappy-auth/login"
			case "absolute":
				target = "https://business.test/app/doc"
			case "cross-owner":
				target = "/other/doc"
			case "bad-host":
				r.Host = "other.test:443"
			}
			h.mu.RLock()
			valid = h.returnOwnerLocked(r, b, scope, target)
			h.mu.RUnlock()
			if valid {
				t.Fatal("invalid return owner accepted")
			}
		})
	}
}

// A publish between dispatch and scope injection cannot change ordinary
// admission, but it must leave that request unable to mint an old-scope return.
func TestSharedHTTPReturnStaleDispatchAndPublishRace(t *testing.T) {
	h := &sharedHTTPListener{}
	frontend := returnFrontendFixture(t)
	h.frontendTLS.Store(frontend)
	entry := returnRouteFixture("owner", "app.business.test", "/", "http")
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	entry.allow = func(net.Addr) bool { close(entered); <-release; return true }
	entry.forward.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scope, ok := businessReturnScopeFrom(r); ok {
			h.mu.RLock()
			valid := h.returnOwnerLocked(r, entry.forward.businessAuth.Load(), scope, "/doc")
			h.mu.RUnlock()
			if valid {
				t.Error("old dispatch minted after publish")
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	h.publish([]httpRoute{entry})
	w := httptest.NewRecorder()
	go func() { defer close(done); h.ServeHTTP(w, returnRequest(t, "app.business.test", "/doc")) }()
	<-entered
	replacement := entry
	replacement.spec.HTTPPreserveHost = true
	h.publish([]httpRoute{replacement})
	close(release)
	<-done
	if w.Code != http.StatusNoContent {
		t.Fatalf("return scope changed ordinary request admission: %d", w.Code)
	}
}

func TestSharedHTTPReturnSelectorPreservesSingletonErrors(t *testing.T) {
	entry := returnRouteFixture("redirect", "app.business.test", "/app", "http")
	entry.spec.HTTPAction = "redirect"
	entry.forward.spec = entry.spec
	entry.forward.l = &httpRuleListener{group: &sharedHTTPListener{listener: &returnAddressListener{}}, owner: entry.forward}
	entry.forward.server = entry.forward.redirectHTTPServer()
	for _, count := range []int{1, 2} {
		h := &sharedHTTPListener{}
		routes := []httpRoute{entry}
		if count == 2 {
			routes = append(routes, returnRouteFixture("other", "other.business.test", "/", "http"))
		}
		h.publish(routes)
		r := returnRequest(t, "app.business.test", "/app/doc")
		r.Method = http.MethodConnect
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 405 || strings.TrimSpace(w.Body.String()) != "connect_unavailable" || w.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("%d routes: status=%d Allow=%q body=%s", count, w.Code, w.Header().Get("Allow"), w.Body.String())
		}
	}
}

type returnAddressListener struct{ net.Listener }

func (*returnAddressListener) Addr() net.Addr { return socketPeer("127.0.0.1:443") }

// Mint must check the login endpoint as well as the destination with the same
// selector. Rejecting all reserved paths here would make that check impossible.
func TestSharedHTTPReturnAuthEndpointOwnership(t *testing.T) {
	h := &sharedHTTPListener{}
	frontend := returnFrontendFixture(t)
	h.frontendTLS.Store(frontend)
	entry := returnRouteFixture("owner", "app.business.test", "/app", "http")
	other := returnRouteFixture("other", "app.business.test", "/other", "http")
	h.publish([]httpRoute{entry, other})
	scope := businessReturnScope{listener: h, forward: entry.forward, frontend: frontend, revision: h.returnRevision}
	r := returnRequest(t, "app.business.test", "/app/doc")
	h.mu.RLock()
	valid := h.returnOwnerLocked(r, entry.forward.businessAuth.Load(), scope, "/app/.happy-auth/login")
	h.mu.RUnlock()
	if !valid {
		t.Fatal("owned canonical login endpoint cannot be verified")
	}
	for _, target := range []string{"/other/.happy-auth/login", "/app/%252ehappy-auth/login"} {
		h.mu.RLock()
		valid := h.returnOwnerLocked(r, entry.forward.businessAuth.Load(), scope, target)
		h.mu.RUnlock()
		if valid {
			t.Fatalf("foreign or ambiguous login endpoint accepted: %s", target)
		}
	}
	reservation := returnRouteFixture("reserved", "app.business.test", "/app/.happy-auth", "http")
	reservation.spec.Enabled, reservation.forward = false, nil
	h.publish([]httpRoute{entry, reservation})
	scope.revision = h.returnRevision
	h.mu.RLock()
	valid = h.returnOwnerLocked(r, entry.forward.businessAuth.Load(), scope, "/app/.happy-auth/login")
	h.mu.RUnlock()
	if valid {
		t.Fatal("login endpoint shadowed by disabled owner accepted")
	}
}

package core

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func staticCacheFixture(t *testing.T) (*forward, *siteSnapshot) {
	t.Helper()
	// The handler only needs Addr. Never serve or dial this owned listener.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := Spec{Name: "cache", Kind: "static", Listen: l.Addr().String(), Site: "cache", Enabled: true,
		StaticPolicy: &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "no-store"}}
	return &forward{spec: s, kind: "static", l: l}, &siteSnapshot{files: map[string]siteAsset{
		"index.html":      {data: []byte("INDEX"), mime: "text/html", etag: `"index"`},
		"docs/index.html": {data: []byte("DOCS"), mime: "text/html", etag: `"docs"`},
		"a?b/index.html":  {data: []byte("ESCAPED"), mime: "text/html"},
		"public/file.txt": {data: []byte("PUBLIC"), mime: "text/plain", etag: `"public"`},
	}}
}

func TestStaticHTTPNoStoreEarlyResponses(t *testing.T) {
	f, site := staticCacheFixture(t)
	handler := f.staticHTTPServer(site).Handler
	for _, tc := range []struct {
		name, method, upgrade, allow, body string
		status                             int
	}{
		{"upgrade", http.MethodGet, "websocket", "", "upgrade_unavailable\n", 501},
		{"method", http.MethodPost, "", "GET, HEAD", "method_unavailable\n", 405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/index.html", nil)
			r.Host = f.spec.Listen
			if tc.upgrade != "" {
				r.Header.Set("Upgrade", tc.upgrade)
				r.Header.Set("Connection", "Upgrade")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			response := w.Result()
			defer response.Body.Close()
			if response.StatusCode != tc.status || response.Header.Get("Allow") != tc.allow || w.Body.String() != tc.body {
				t.Fatalf("status=%d Allow=%q body=%q, want %d %q %q", response.StatusCode, response.Header.Get("Allow"), w.Body.String(), tc.status, tc.allow, tc.body)
			}
			if got := response.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control=%q, want no-store for selected static %s response", got, tc.name)
			}
		})
	}
}

func TestStaticHTTPNoStoreValidationResponses(t *testing.T) {
	for _, tc := range []struct {
		name, method, target, body string
		configure                  func(*forward, *http.Request)
		status                     int
	}{
		{"host", "GET", "/index.html", "invalid_site_request\n", func(_ *forward, r *http.Request) { r.Host = "other.test:18888" }, 400},
		{"host_policy", "GET", "/index.html", "host_not_matched\n", func(f *forward, r *http.Request) {
			_, port, _ := net.SplitHostPort(f.spec.Listen)
			f.spec.HTTPHost = "cache.test:" + port
			r.Host = "other.test:" + port
		}, 421},
		{"absolute_target", "GET", "/index.html", "invalid_site_request\n", func(_ *forward, r *http.Request) { r.URL.Scheme, r.URL.Host = "http", r.Host }, 400},
		{"opaque_target", "GET", "/index.html", "invalid_site_request\n", func(_ *forward, r *http.Request) { r.URL.Opaque = "/index.html" }, 400},
		{"traversal", "GET", "/docs/../index.html", "invalid_site_path\n", nil, 400},
		{"encoded_separator", "GET", "/docs%2findex.html", "invalid_site_path\n", nil, 400},
		{"outside_mount", "GET", "/elsewhere", "invalid_site_path\n", func(f *forward, _ *http.Request) { f.spec.HTTPPathPrefix = "/site"; f.spec.HTTPStripPrefix = true }, 404},
		{"reserved", "GET", "/.happy-auth/login", "404 page not found\n", nil, 404},
		{"nested_reserved", "GET", "/docs/.happy-auth/login", "404 page not found\n", nil, 404},
		{"connect", "CONNECT", "/index.html", "connect_unavailable\n", nil, 405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, site := staticCacheFixture(t)
			r := httptest.NewRequest(tc.method, tc.target, nil)
			r.Host = f.spec.Listen
			if tc.configure != nil {
				tc.configure(f, r)
			}
			w := httptest.NewRecorder()
			f.staticHTTPServer(site).Handler.ServeHTTP(w, r)
			response := w.Result()
			defer response.Body.Close()
			if response.StatusCode != tc.status || w.Body.String() != tc.body || response.Header.Get("Allow") != "" || response.Header.Get("Location") != "" {
				t.Fatalf("status=%d headers=%v body=%q, want %d %q", response.StatusCode, response.Header, w.Body.String(), tc.status, tc.body)
			}
			if got := response.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control=%q, want no-store for selected static %s response", got, tc.name)
			}
		})
	}
}

func TestStaticHTTPNoStoreContentAndRedirects(t *testing.T) {
	f, site := staticCacheFixture(t)
	f.spec.HTTPPathPrefix, f.spec.HTTPStripPrefix = "/site", true
	handler := f.staticHTTPServer(site).Handler
	for _, tc := range []struct {
		name, method, target, conditional, ranges string
		status                                    int
		body, location, contentRange              string
	}{
		{"get", "GET", "/site/index.html", "", "", 200, "INDEX", "", ""},
		{"head", "HEAD", "/site/index.html", "", "", 200, "", "", ""},
		{"conditional", "GET", "/site/index.html", `"index"`, "", 304, "", "", ""},
		{"range", "GET", "/site/index.html", "", "bytes=1-3", 206, "NDE", "", "bytes 1-3/5"},
		{"multiple_ranges", "GET", "/site/index.html", "", "bytes=0-1,3-4", 416, "range_unavailable\n", "", ""},
		{"missing", "GET", "/site/missing", "", "", 404, "404 page not found\n", "", ""},
		{"mount_redirect", "GET", "/site?keep=1", "", "", 301, "", "/site/?keep=1", ""},
		{"directory_redirect", "GET", "/site/docs?keep=1", "", "", 301, "<a href=\"/docs/?keep=1\">Moved Permanently</a>.\n\n", "/site/docs/?keep=1", ""},
		{"escaped_directory_redirect", "GET", "/site/a%3Fb?keep=1", "", "", 301, "<a href=\"/a%3Fb/?keep=1\">Moved Permanently</a>.\n\n", "/site/a%3Fb/?keep=1", ""},
		{"directory_index", "GET", "/site/docs/", "", "", 200, "DOCS", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			r.Host = f.spec.Listen
			if tc.conditional != "" {
				r.Header.Set("If-None-Match", tc.conditional)
			}
			if tc.ranges != "" {
				r.Header.Set("Range", tc.ranges)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			response := w.Result()
			defer response.Body.Close()
			if response.StatusCode != tc.status || w.Body.String() != tc.body || response.Header.Get("Location") != tc.location || response.Header.Get("Content-Range") != tc.contentRange || response.Header.Get("Allow") != "" {
				t.Fatalf("status=%d headers=%v body=%q, want %d Location=%q Content-Range=%q body=%q", response.StatusCode, response.Header, w.Body.String(), tc.status, tc.location, tc.contentRange, tc.body)
			}
			if got := response.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control=%q, want no-store", got)
			}
		})
	}
}

func TestStaticHTTPCachePolicyControls(t *testing.T) {
	for _, policy := range []struct {
		name, cache string
		p           *StaticSitePolicy
	}{
		{"legacy", "public, max-age=60, must-revalidate", nil},
		{"revalidate", "public, max-age=0, must-revalidate", &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "revalidate"}},
	} {
		t.Run(policy.name, func(t *testing.T) {
			f, site := staticCacheFixture(t)
			f.spec.StaticPolicy = policy.p
			f.spec.HTTPPathPrefix, f.spec.HTTPStripPrefix = "/site", true
			handler := f.staticHTTPServer(site).Handler
			for _, tc := range []struct {
				name, method, target, body, allow, location string
				status                                      int
				cached                                      bool
			}{
				{"get", "GET", "/site/index.html", "INDEX", "", "", 200, true},
				{"head", "HEAD", "/site/index.html", "", "", "", 200, true},
				{"conditional", "GET", "/site/index.html", "", "", "", 304, true},
				{"mount_redirect", "GET", "/site?keep=1", "", "", "/site/?keep=1", 301, true},
				{"upgrade", "GET", "/site/index.html", "upgrade_unavailable\n", "", "", 501, false},
				{"method", "POST", "/site/index.html", "method_unavailable\n", "GET, HEAD", "", 405, false},
				{"host", "GET", "/site/index.html", "invalid_site_request\n", "", "", 400, false},
				{"reserved", "GET", "/site/.happy-auth/login", "404 page not found\n", "", "", 404, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r := httptest.NewRequest(tc.method, tc.target, nil)
					r.Host = f.spec.Listen
					switch tc.name {
					case "conditional":
						r.Header.Set("If-None-Match", `"index"`)
					case "upgrade":
						r.Header.Set("Upgrade", "websocket")
						r.Header.Set("Connection", "Upgrade")
					case "host":
						r.Host = "other.test:18888"
					}
					w := httptest.NewRecorder()
					handler.ServeHTTP(w, r)
					response := w.Result()
					defer response.Body.Close()
					wantCache := ""
					if tc.cached {
						wantCache = policy.cache
					}
					if response.StatusCode != tc.status || w.Body.String() != tc.body || response.Header.Get("Allow") != tc.allow || response.Header.Get("Location") != tc.location || response.Header.Get("Cache-Control") != wantCache || response.Header.Get("Vary") != "" {
						t.Fatalf("status=%d headers=%v body=%q, want %d Cache-Control=%q Allow=%q Location=%q body=%q", response.StatusCode, response.Header, w.Body.String(), tc.status, wantCache, tc.allow, tc.location, tc.body)
					}
				})
			}
		})
	}
}

func TestStaticHTTPNoStorePreservesAuthCache(t *testing.T) {
	for _, mode := range []string{"legacy", "revalidate", "no-store"} {
		t.Run(mode, func(t *testing.T) {
			f, site := staticCacheFixture(t)
			b, authSpec := syntheticBusinessRuntime(t)
			f.spec.Name, f.spec.HTTPAuth = authSpec.Name, authSpec.HTTPAuth
			if mode == "legacy" {
				f.spec.StaticPolicy = nil
			} else {
				f.spec.StaticPolicy.CacheMode = mode
			}
			b.binding.policyDigest = digest(f.spec)
			f.businessAuth.Store(b)
			handler := f.staticHTTPServer(site).Handler
			for _, tc := range []struct {
				name, method, target, body string
				status                     int
				auth                       bool
			}{
				{"host", "GET", "/index.html", "invalid_site_request\n", 400, false},
				{"required", "GET", "/index.html", "business_auth_required\n", 401, false},
				{"plaintext", "GET", "/index.html", "business_auth_https_required\n", 426, false},
				{"locked", "GET", "/public/file.txt", "business_auth_locked\n", 503, false},
				{"get", "GET", "/index.html", "INDEX", 200, true},
				{"conditional", "GET", "/index.html", "", 304, true},
				{"excluded", "GET", "/public/file.txt", "PUBLIC", 200, false},
				{"method", "POST", "/index.html", "method_unavailable\n", 405, true},
				{"upgrade", "GET", "/index.html", "upgrade_unavailable\n", 501, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					f.businessAuth.Store(b)
					r := httptest.NewRequest(tc.method, tc.target, nil)
					r.Host = f.spec.Listen
					r.TLS = &tls.ConnectionState{}
					if tc.auth {
						r.SetBasicAuth("visitor", "correct horse synthetic business password")
					}
					switch tc.name {
					case "host":
						r.Host = "other.test:18888"
					case "conditional":
						r.Header.Set("If-None-Match", `"index"`)
					case "plaintext":
						r.TLS = nil
					case "locked":
						f.businessAuth.Store(nil)
					case "upgrade":
						r.Header.Set("Upgrade", "websocket")
						r.Header.Set("Connection", "Upgrade")
					}
					w := httptest.NewRecorder()
					w.Header().Add("Vary", "Origin, ACCEPT-LANGUAGE")
					w.Header().Add("Vary", "origin")
					handler.ServeHTTP(w, r)
					response := w.Result()
					defer response.Body.Close()
					if response.StatusCode != tc.status || w.Body.String() != tc.body || response.Header.Get("Cache-Control") != "no-store" {
						t.Fatalf("status=%d headers=%v body=%q, want %d no-store body=%q", response.StatusCode, response.Header, w.Body.String(), tc.status, tc.body)
					}
					if tc.name == "method" && response.Header.Get("Allow") != "GET, HEAD" {
						t.Error("method lost Allow")
					}
					requireAuthVary(t, response.Header, "Origin", "Accept-Language", "Authorization", "Cookie")
				})
			}
		})
	}
}

func TestStaticNoStoreWriterFinalHeader(t *testing.T) {
	for _, explicit := range []bool{true, false} {
		name := "implicit"
		if explicit {
			name = "explicit"
		}
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writer := staticNoStoreWriter{w}
			// Simulate a lower handler replacing the header after the wrapper exists.
			w.Header().Set("Cache-Control", "public, max-age=3600")
			wantStatus := 200
			if explicit {
				writer.WriteHeader(503)
				wantStatus = 503
			}
			if _, err := writer.Write([]byte("BODY")); err != nil {
				t.Fatal(err)
			}
			response := w.Result()
			defer response.Body.Close()
			if response.StatusCode != wantStatus || response.Header.Get("Cache-Control") != "no-store" || w.Body.String() != "BODY" {
				t.Fatalf("status=%d headers=%v body=%q", response.StatusCode, response.Header, w.Body.String())
			}
		})
	}
}

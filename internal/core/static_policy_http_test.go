package core

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStaticPolicyOrderAndSafeFallback(t *testing.T) {
	site := &siteSnapshot{files: map[string]siteAsset{"home.html": {data: []byte("HOME"), mime: "text/html", etag: `"home"`}, "dir/start.html": {data: []byte("DIR"), mime: "text/html"}, "dir/a b.txt": {data: []byte("text"), mime: "text/plain"}, "404.html": {data: []byte("MISSING"), mime: "text/html"}}}
	for _, tc := range []struct {
		name, path, accept, method string
		p                          StaticSitePolicy
		code                       int
		body, location             string
	}{
		{"spa", "/route", "text/html", "GET", StaticSitePolicy{SPAFallback: "home.html"}, 200, "HOME", ""},
		{"missing asset", "/route.js", "text/html", "GET", StaticSitePolicy{SPAFallback: "home.html"}, 404, "404 page not found\n", ""},
		{"nonhtml", "/route", "application/json", "GET", StaticSitePolicy{SPAFallback: "home.html"}, 404, "404 page not found\n", ""},
		{"directory redirect", "/dir?query=1", "", "GET", StaticSitePolicy{IndexFiles: []string{"start.html"}}, 301, "", "/dir/?query=1"},
		{"directory index", "/dir/", "", "GET", StaticSitePolicy{IndexFiles: []string{"start.html"}}, 200, "DIR", ""},
		{"custom404 head", "/missing", "", "HEAD", StaticSitePolicy{NotFoundFile: "404.html"}, 404, "", ""},
		{"custom404", "/missing", "", "GET", StaticSitePolicy{NotFoundFile: "404.html"}, 404, "MISSING", ""},
		{"reserved", "/.happy-auth/login", "text/html", "GET", StaticSitePolicy{SPAFallback: "home.html"}, 404, "404 page not found\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.p.Version = "rebuild-v1"
			tc.p.CacheMode = "no-store"
			r := httptest.NewRequest(tc.method, tc.path, nil)
			r.Host = "site.test"
			r.Header.Set("Accept", tc.accept)
			w := httptest.NewRecorder()
			site.serveWithPolicy(w, r, "site.test", &tc.p)
			if w.Code != tc.code || tc.location == "" && w.Body.String() != tc.body || w.Header().Get("Location") != tc.location {
				t.Fatalf("%d %q location=%q", w.Code, w.Body.String(), w.Header().Get("Location"))
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("cache missing")
			}
		})
	}
}

func TestStaticPolicyListingAndConditional404(t *testing.T) {
	site := &siteSnapshot{files: map[string]siteAsset{"dir/a & b.txt": {data: []byte("data"), mime: "text/plain"}, "dir/sub/one.html": {data: []byte("one"), mime: "text/html"}, "404.html": {data: []byte("missing"), mime: "text/html", etag: `"missing"`}}}
	p := &StaticSitePolicy{Version: "rebuild-v1", DirectoryListing: true, CacheMode: "no-store"}
	r := httptest.NewRequest("GET", "/dir/", nil)
	r.Host = "site.test"
	w := httptest.NewRecorder()
	site.serveWithPolicy(w, r, "site.test", p)
	if !strings.Contains(w.Body.String(), `a%20&amp;%20b.txt`) || !strings.Contains(w.Body.String(), `a &amp; b.txt`) || !strings.Contains(w.Body.String(), `href="sub/"`) || strings.Contains(w.Body.String(), "one.html") {
		t.Fatal("unsafe/nonlocal listing", w.Body.String())
	}
	p.DirectoryListing = false
	p.NotFoundFile = "404.html"
	r = httptest.NewRequest("GET", "/no-such", nil)
	r.Host = "site.test"
	r.Header.Set("If-None-Match", `"missing"`)
	r.Header.Set("Range", "bytes=0-1")
	w = httptest.NewRecorder()
	site.serveWithPolicy(w, r, "site.test", p)
	if w.Code != 404 || w.Body.String() != "missing" {
		t.Fatal("custom404 became conditional success", w.Code, w.Body.String())
	}
	if validateStaticPolicySnapshot(site, &StaticSitePolicy{SPAFallback: "unavailable.html"}) == nil {
		t.Fatal("missing reference admitted")
	}
}

func TestStaticPolicyDirectoryRedirectPreservesEscapedPath(t *testing.T) {
	site := &siteSnapshot{files: map[string]siteAsset{"a?b/index.html": {data: []byte("question"), mime: "text/html"}, "a#b/index.html": {data: []byte("fragment"), mime: "text/html"}}}
	p := &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "revalidate"}
	for _, target := range []string{"/a%3Fb?original=1", "/a%23b?original=1"} {
		r := httptest.NewRequest("GET", target, nil)
		r.Host = "site.test"
		w := httptest.NewRecorder()
		site.serveWithPolicy(w, r, "site.test", p)
		want := strings.Split(target, "?")[0] + "/?original=1"
		if w.Code != 301 || w.Header().Get("Location") != want {
			t.Fatalf("encoded directory %s redirected to %q, want %q", target, w.Header().Get("Location"), want)
		}
	}
}

func TestStaticPolicyAcceptHeaderValuesAndFiniteQuality(t *testing.T) {
	site := &siteSnapshot{files: map[string]siteAsset{"index.html": {data: []byte("SPA"), mime: "text/html"}}}
	p := &StaticSitePolicy{Version: "rebuild-v1", SPAFallback: "index.html", CacheMode: "no-store"}
	for _, tc := range []struct {
		values []string
		want   int
	}{{[]string{"application/json", "text/html"}, 200}, {[]string{"text/html;q=NaN"}, 404}, {[]string{"text/html;q=+Inf"}, 404}, {[]string{"text/html;q=0"}, 404}} {
		r := httptest.NewRequest("GET", "/route", nil)
		r.Host = "site.test"
		for _, value := range tc.values {
			r.Header.Add("Accept", value)
		}
		w := httptest.NewRecorder()
		site.serveWithPolicy(w, r, "site.test", p)
		if w.Code != tc.want {
			t.Fatalf("Accept %v got %d want %d", tc.values, w.Code, tc.want)
		}
	}
}

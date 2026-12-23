package server

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"happy.local/happy/internal/core"
)

const legacyPage = "<!doctype html><title>legacy</title><div id=app></div>"
const consolePage = "<!doctype html><title>console</title><div id=app></div>"

var oldBuild = fstest.MapFS{
	"index.html":                {Data: []byte(legacyPage)},
	"assets/index-Ab12Cd34.js":  {Data: []byte("console.log('legacy')")},
	"assets/index-Ab12Cd34.css": {Data: []byte("body{color:black}")},
	"brand/logo.svg":            {Data: []byte("<svg/>")},
	"licenses/vue.txt":          {Data: []byte("MIT")},
	"happy-internal-gzip/assets/index-Ab12Cd34.js.gz": {Data: []byte("not a real gzip member")},
}

var newBuild = fstest.MapFS{
	"index.html":                             {Data: []byte(consolePage)},
	"assets/index-Wxyz5678.js":               {Data: []byte("console.log('new')")},
	"assets/index-Wxyz5678.css":              {Data: []byte("body{color:green}")},
	"assets/central-locale-en-Ab12Cd34.json": {Data: []byte("{}")},
	"brand/mark.svg":                         {Data: []byte("<svg id=new/>")},
	"NOTICE.txt":                             {Data: []byte("not fingerprinted")},
}

// staticServer serves the old console from oldBuild and, when withConsole
// is set, the new console from newBuild.
func staticServer(t *testing.T, withConsole bool) *Server {
	t.Helper()
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	s := New(g, "127.0.0.1:16666", oldBuild)
	if withConsole {
		if e = s.MountConsole(newBuild); e != nil {
			t.Fatal(e)
		}
	}
	return s
}

func get(s *Server, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1:16666"+target, nil))
	return w
}

func TestLegacyRoutesServeTheOldConsolePage(t *testing.T) {
	s := staticServer(t, true)
	for _, target := range []string{"/legacy", "/legacy/", "/legacy/network/ddns", "/legacy/deep/route/", "//legacy//x"} {
		w := get(s, target)
		if w.Code != 200 || w.Body.String() != legacyPage {
			t.Fatalf("%s: %d %q", target, w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") || w.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("%s: %v", target, w.Header())
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s: the legacy page lost its security headers", target)
		}
	}
	// HEAD describes the page without a body.
	r := httptest.NewRequest("HEAD", "http://127.0.0.1:16666/legacy/", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("HEAD on the legacy page", w.Code, w.Body.String())
	}
}

func TestConsoleRoutesServeTheNewConsolePage(t *testing.T) {
	s := staticServer(t, true)
	for _, target := range []string{"/", "/setup", "/login", "/overview", "/system/settings", "/sites/example.com", "/a/b/c-d_e", "/index.html", "/legacyx", "/appx"} {
		w := get(s, target)
		if w.Code != 200 || w.Body.String() != consolePage {
			t.Fatalf("%s: %d %q", target, w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") || w.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("%s: %v", target, w.Header())
		}
	}
	r := httptest.NewRequest("HEAD", "http://127.0.0.1:16666/overview", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("HEAD on a console route", w.Code, w.Body.String())
	}
}

func TestOldConsoleFilesStayAtTheirOwnAddresses(t *testing.T) {
	s := staticServer(t, true)
	for target, want := range map[string]string{
		"/assets/index-Ab12Cd34.js":  "console.log('legacy')",
		"/assets/index-Ab12Cd34.css": "body{color:black}",
		"/brand/logo.svg":            "<svg/>",
		"/licenses/vue.txt":          "MIT",
	} {
		w := get(s, target)
		if w.Code != 200 || w.Body.String() != want {
			t.Fatalf("%s: %d %q", target, w.Code, w.Body.String())
		}
		// Unchanged from before the new console existed.
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: cache policy changed: %q", target, w.Header().Get("Cache-Control"))
		}
	}
	// A missing old file is not a console route.
	if w := get(s, "/assets/index-Missing1.js"); w.Code != 404 || w.Body.String() == consolePage {
		t.Fatal("a missing old asset fell through to the console page", w.Code)
	}
	if w := get(s, "/licenses/absent.txt"); w.Code != 404 {
		t.Fatal("a missing old license fell through to the console page", w.Code)
	}
}

func TestConsoleFilesAreImmutableOnlyWhenFingerprinted(t *testing.T) {
	s := staticServer(t, true)
	for target, want := range map[string]struct{ body, contentType, cache string }{
		"/app/assets/index-Wxyz5678.js":  {"console.log('new')", "text/javascript", "public, max-age=31536000, immutable"},
		"/app/assets/index-Wxyz5678.css": {"body{color:green}", "text/css", "public, max-age=31536000, immutable"},
		"/app/brand/mark.svg":            {"<svg id=new/>", "image/svg+xml", "no-cache"},
		"/app/NOTICE.txt":                {"not fingerprinted", "text/plain", "no-cache"},
	} {
		w := get(s, target)
		ct := w.Header().Get("Content-Type")
		if w.Code != 200 || w.Body.String() != want.body || !strings.HasPrefix(ct, want.contentType) || w.Header().Get("Cache-Control") != want.cache {
			t.Fatalf("%s: %d %q %q %q", target, w.Code, w.Body.String(), ct, w.Header().Get("Cache-Control"))
		}
	}
	// Ranges work on console files.
	r := httptest.NewRequest("GET", "http://127.0.0.1:16666/app/assets/index-Wxyz5678.js", nil)
	r.Header.Set("Range", "bytes=0-6")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusPartialContent || w.Body.String() != "console" {
		t.Fatal("range request on a console file", w.Code, w.Body.String())
	}
}

func TestConsoleFilesDoNotListDirectoriesOrEscape(t *testing.T) {
	s := staticServer(t, true)
	for target, want := range map[string]struct {
		status int
		body   string
	}{
		"/app":                     {404, ""},
		"/app/":                    {404, ""},
		"/app/brand":               {404, ""},
		"/app/brand/":              {404, ""},
		"/app/assets/":             {404, ""},
		"/app/assets/absent.js":    {404, ""},
		"/app/index.html":          {404, ""},
		"/app/brand/../index.html": {404, ""},
		"/app/../index.html":       {200, consolePage},
		"/app/%2e%2e/index.html":   {200, consolePage},
		"/app/./brand/mark.svg":    {200, "<svg id=new/>"},
		// Resolved to /brand/mark.svg: the old console's namespace, where no such file exists.
		"/app/..%2fbrand%2fmark.svg":      {404, "404 page not found\n"},
		"/app/..%2F..%2Fbrand%2Flogo.svg": {200, "<svg/>"},
	} {
		w := get(s, target)
		if w.Code != want.status || want.status == 200 && w.Body.String() != want.body || want.status == 404 && w.Body.String() != "404 page not found\n" {
			t.Fatalf("%s: %d %q, want %d %q", target, w.Code, w.Body.String(), want.status, want.body)
		}
	}
}

func TestStaticRoutesRefuseWritesAndThePrivateNamespace(t *testing.T) {
	s := staticServer(t, true)
	for _, target := range []string{"/", "/legacy/", "/overview", "/app/assets/index-Wxyz5678.js", "/assets/index-Ab12Cd34.js"} {
		for _, method := range []string{"POST", "PUT", "DELETE", "PATCH"} {
			r := httptest.NewRequest(method, "http://127.0.0.1:16666"+target, strings.NewReader("{}"))
			r.Header.Set("Origin", "http://127.0.0.1:16666")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != 404 {
				t.Fatalf("%s %s: %d", method, target, w.Code)
			}
		}
	}
	for _, target := range []string{"/happy-internal-gzip", "/happy-internal-gzip/", "/happy-internal-gzip/assets/index-Ab12Cd34.js.gz", "/happy-internal-gzipx"} {
		w := get(s, target)
		if target == "/happy-internal-gzipx" {
			// Not the private namespace: an ordinary console route.
			if w.Code != 200 || w.Body.String() != consolePage {
				t.Fatal(target, w.Code)
			}
			continue
		}
		if w.Code != 404 || strings.Contains(w.Body.String(), "gzip member") {
			t.Fatalf("%s: %d %q", target, w.Code, w.Body.String())
		}
	}
}

func TestWithoutANewConsoleTheOldOneKeepsTheRoot(t *testing.T) {
	s := staticServer(t, false)
	if w := get(s, "/"); w.Code != 200 || w.Body.String() != legacyPage {
		t.Fatal("the root changed without a new console", w.Code)
	}
	if w := get(s, "/legacy/"); w.Code != 200 || w.Body.String() != legacyPage {
		t.Fatal("the legacy address needs the old console", w.Code)
	}
	if w := get(s, "/overview"); w.Code != 404 {
		t.Fatal("an unknown route was served without a new console", w.Code)
	}
	if w := get(s, "/app/assets/index-Wxyz5678.js"); w.Code != 404 {
		t.Fatal("a console file was served without a console", w.Code)
	}
}

func TestWithoutAnyFilesOnlyAMountedConsoleIsServed(t *testing.T) {
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	s := New(g, "127.0.0.1:16666", nil)
	if w := get(s, "/"); w.Code != 404 {
		t.Fatal("something was served without files", w.Code)
	}
	if e = s.MountConsole(newBuild); e != nil {
		t.Fatal(e)
	}
	if w := get(s, "/setup"); w.Code != 200 || w.Body.String() != consolePage {
		t.Fatal("the mounted console was not served", w.Code)
	}
	if w := get(s, "/legacy/"); w.Code != 404 {
		t.Fatal("a legacy page was served without the old console", w.Code)
	}
}

func TestMountConsoleNeedsARealPage(t *testing.T) {
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	s := New(g, "127.0.0.1:16666", nil)
	for name, files := range map[string]fs.FS{
		"no page":      fstest.MapFS{"assets/a-Bcdefgh1.js": {Data: []byte("x")}},
		"empty page":   fstest.MapFS{"index.html": {Data: []byte("  \n")}},
		"page in file": fstest.MapFS{"index.html/x": {Data: []byte("<p>")}},
	} {
		if e = s.MountConsole(files); e == nil {
			t.Fatalf("%s: mounted", name)
		}
	}
	if w := get(s, "/"); w.Code != 404 {
		t.Fatal("a refused mount left a console behind", w.Code)
	}
	if e = s.MountConsole(fstest.MapFS{"index.html": {Data: []byte("<p>ok</p>")}}); e != nil {
		t.Fatal("a page without any other file was refused", e)
	}
	if w := get(s, "/"); w.Code != 200 || w.Body.String() != "<p>ok</p>" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := get(s, "/app/anything.js"); w.Code != 404 {
		t.Fatal("a console without files served one", w.Code)
	}
}

// A file system whose files cannot seek is still served, from memory.
type seeklessFS struct{ fs.FS }

func (seeklessFS) Open(name string) (fs.File, error) {
	f, e := fstest.MapFS{"index.html": {Data: []byte(consolePage)}, "brand/mark.svg": {Data: []byte("<svg id=new/>")}}.Open(name)
	if e != nil {
		return nil, e
	}
	return seeklessFile{f}, nil
}

// seeklessFile deliberately has no Seek: only Read, Stat and Close.
type seeklessFile struct{ fs.File }

func TestConsoleFilesNeedNotBeSeekable(t *testing.T) {
	g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	s := New(g, "127.0.0.1:16666", nil)
	if e = s.MountConsole(seeklessFS{}); e != nil {
		t.Fatal(e)
	}
	if w := get(s, "/app/brand/mark.svg"); w.Code != 200 || w.Body.String() != "<svg id=new/>" {
		t.Fatal(w.Code, w.Body.String())
	}
}

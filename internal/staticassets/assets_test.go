package staticassets

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const example = "assets/index-A17x_31b.js"
const hiddenExample = "happy-internal-gzip/" + example + ".gz"

func TestHashedAssetRepresentations(t *testing.T) {
	full := []byte(strings.Repeat("console.log('owned static fixture');\n", 60))
	var packed bytes.Buffer
	g := gzip.NewWriter(&packed)
	if _, err := g.Write(full); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	modified := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	fs := fstest.MapFS{
		example:       {Data: full, ModTime: modified},
		hiddenExample: {Data: packed.Bytes()},
		"app.css":     {Data: []byte("body { color: red }")},
		"index.html":  {Data: []byte("<h1>Owned fixture</h1>")},
	}
	handler := New(fs)
	selectAsset := func(method, path, encoding, byteRange, modifiedSince string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://localhost/"+path, nil)
		if encoding != "" {
			req.Header.Set("Accept-Encoding", encoding)
		}
		if byteRange != "" {
			req.Header.Set("Range", byteRange)
		}
		if modifiedSince != "" {
			req.Header.Set("If-Modified-Since", modifiedSince)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	for _, c := range []struct {
		name, method, encoding, byteRange, stamp, expectedEncoding string
		status                                                     int
		want                                                       []byte
	}{
		{"direct", "GET", "", "", "", "", 200, full},
		{"gzip", "GET", "gzip", "", "", "gzip", 200, packed.Bytes()},
		{"gzip-head", "HEAD", "gzip", "", "", "gzip", 200, nil},
		{"identity-q", "GET", "gzip;q=0.5, identity;q=0.9", "", "", "", 200, full},
		{"forbid-gzip", "GET", "gzip;q=0,*;q=1", "", "", "", 200, full},
		{"gzip-only-wild", "GET", "*;q=1, identity;q=0", "", "", "gzip", 200, packed.Bytes()},
		{"not-acceptable", "GET", "gzip;q=0, identity;q=0", "", "", "", 406, nil},
		{"range-identity", "GET", "gzip", "bytes=0-7", "", "", 206, full[:8]},
		{"range-gzip-only", "GET", "gzip,identity;q=0", "bytes=0-7", "", "gzip", 200, packed.Bytes()},
		{"conditional", "GET", "gzip", "", modified.Format(http.TimeFormat), "", 304, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			found := selectAsset(c.method, example, c.encoding, c.byteRange, c.stamp)
			if found.Code != c.status || found.Header().Get("Content-Encoding") != c.expectedEncoding ||
				!strings.Contains(found.Header().Get("Vary"), "Accept-Encoding") {
				t.Fatalf("status=%d encoding=%q vary=%q", found.Code, found.Header().Get("Content-Encoding"), found.Header().Get("Vary"))
			}
			if c.status != 406 && !bytes.Equal(found.Body.Bytes(), c.want) {
				t.Fatal("not exact selected representation")
			}
			if c.expectedEncoding == "gzip" {
				if found.Header().Get("Content-Length") != strconv.Itoa(packed.Len()) || found.Header().Get("Content-Range") != "" || found.Header().Get("Accept-Ranges") != "" || !strings.Contains(found.Header().Get("Content-Type"), "javascript") {
					t.Fatal("wrong encoded representation metadata")
				}
				if c.method == "GET" {
					r, err := gzip.NewReader(found.Body)
					if err != nil {
						t.Fatal(err)
					}
					decoded, err := io.ReadAll(r)
					if err != nil || !bytes.Equal(decoded, full) {
						t.Fatal("wrong undecoded asset", err)
					}
				}
			}
		})
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/"+example, nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-Unmodified-Since", modified.Add(-time.Hour).Format(http.TimeFormat))
	failed := httptest.NewRecorder()
	handler.ServeHTTP(failed, req)
	if failed.Code != 412 || failed.Header().Get("Content-Encoding") != "" || failed.Header().Get("Content-Length") != "" || failed.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatal("precondition failure must not claim encoded representation bytes")
	}
	for _, path := range []string{hiddenExample, "happy-internal-gzip/", "happy-internal-gzip/index.html", "%68appy-internal-gzip/" + example + ".gz"} {
		if found := selectAsset("GET", path, "gzip", "", ""); found.Code != 404 {
			t.Fatalf("served reserved artifact %d", found.Code)
		}
	}
	if found := selectAsset("GET", "", "gzip", "", ""); found.Code != 200 || found.Header().Get("Content-Encoding") != "" {
		t.Fatal("unexpected HTML encoding")
	}
	if found := selectAsset("HEAD", "", "gzip", "", ""); found.Code != 404 {
		t.Fatal("unrelated static HEAD requirement changed")
	}
	delete(fs, "index.html")
	if found := selectAsset("GET", "", "gzip", "", ""); found.Code != 200 || strings.Contains(found.Body.String(), "happy-internal-gzip") {
		t.Fatal("reserved sidecars listed")
	}
	delete(fs, hiddenExample)
	if found := selectAsset("GET", example, "gzip", "", ""); found.Code != 200 || !bytes.Equal(found.Body.Bytes(), full) || found.Header().Get("Content-Encoding") != "" {
		t.Fatal("missing variant did not preserve original")
	}
}

func TestCentralLocaleRepresentationsStayWithinPublishedNamespace(t *testing.T) {
	const name = "assets/central-locale-zh-Hans-A17x_31b.json"
	const lookalike = "assets/central-locale-en-L00kal1k.json"
	const other = "assets/central-locale-es-L00kal1k.json"
	const sidecarPrefix = "happy-internal-gzip/central-locales/"
	const hidden = sidecarPrefix + name + ".gz"
	full := []byte(`{"locale":"zh-Hans","messages":{"owned":"` + strings.Repeat("owned locale", 40) + `"}}`)
	var packed bytes.Buffer
	gz := gzip.NewWriter(&packed)
	if _, err := gz.Write(full); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	fs := fstest.MapFS{
		name: {Data: full}, hidden: {Data: packed.Bytes()},
		lookalike: {Data: full}, "happy-internal-gzip/" + lookalike + ".gz": {Data: packed.Bytes()},
		other: {Data: full}, sidecarPrefix + other + ".gz": {Data: packed.Bytes()},
	}
	h := New(fs)
	for _, c := range []struct {
		method, path, encoding, byteRange string
		status                            int
		coded                             bool
		body                              []byte
	}{
		{"GET", name, "gzip", "", 200, true, packed.Bytes()},
		{"GET", name, "", "", 200, false, full},
		{"HEAD", name, "gzip", "", 200, true, nil},
		{"GET", name, "gzip", "bytes=0-7", 206, false, full[:8]},
		{"GET", lookalike, "gzip", "", 200, false, full},
		{"HEAD", lookalike, "gzip", "", 404, false, nil},
		{"GET", other, "gzip", "", 200, false, full},
		{"GET", hidden, "gzip", "", 404, false, nil},
	} {
		r := httptest.NewRequest(c.method, "http://localhost/"+c.path, nil)
		r.Header.Set("Accept-Encoding", c.encoding)
		r.Header.Set("Range", c.byteRange)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status || (w.Header().Get("Content-Encoding") == "gzip") != c.coded ||
			c.status != 404 && !bytes.Equal(w.Body.Bytes(), c.body) {
			t.Fatalf("%s %s: status %d encoding %q", c.method, c.path, w.Code, w.Header().Get("Content-Encoding"))
		}
		if c.path == name && (w.Header().Get("Vary") != "Accept-Encoding" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json")) {
			t.Fatalf("incorrect JSON metadata, vary=%q type=%q", w.Header().Get("Vary"), w.Header().Get("Content-Type"))
		}
		if c.coded && w.Header().Get("Content-Length") != strconv.Itoa(packed.Len()) {
			t.Fatal("incorrect coded length")
		}
	}
}

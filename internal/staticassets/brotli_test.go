package staticassets

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestBrotliEntryNegotiationAndExactPairing(t *testing.T) {
	plain := []byte(strings.Repeat("console.log('owned fixture é');\n", 250))
	br, err := hex.DecodeString("1b3920f81d07762ce33c0b96361fa637bcde7de3f17e92524a9454d8492db3e12c64960713065eb6d1c5aa43f834d31700f2f7c6716a00")
	if err != nil {
		t.Fatal(err)
	}
	var z bytes.Buffer
	gz := gzip.NewWriter(&z)
	if _, err := gz.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	assets := fstest.MapFS{
		example:                 {Data: plain, ModTime: stamp},
		hiddenExample:           {Data: z.Bytes()},
		brotliDir + "/manifest": {Data: []byte(fmt.Sprintf("%s\n%x\n%x\n", example, sha256.Sum256(plain), sha256.Sum256(br)))},
		brotliPath(example):     {Data: br},
	}
	request := func(h http.Handler, method, path, enc string, extra map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://localhost/"+path, nil)
		req.Header.Set("Accept-Encoding", enc)
		for key, val := range extra {
			req.Header.Set(key, val)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	h := New(assets)
	for _, c := range []struct {
		name, method, offer, want string
		status                    int
		extra                     map[string]string
		bytes                     []byte
	}{
		{"tie", "GET", "gzip, br", "br", 200, nil, br},
		{"gzip-only", "GET", "gzip", "gzip", 200, nil, z.Bytes()},
		{"wildcard remains gzip", "GET", "*", "gzip", 200, nil, z.Bytes()},
		{"higher gzip", "GET", "gzip, br;q=0.5, identity;q=0", "gzip", 200, nil, z.Bytes()},
		{"malformed br ignored", "GET", "gzip, br;q=x", "gzip", 200, nil, z.Bytes()},
		{"lower duplicate honored", "GET", "gzip, br, br;q=0", "gzip", 200, nil, z.Bytes()},
		{"identity wins", "GET", "br;q=0.5", "", 200, nil, plain},
		{"head", "HEAD", "br", "br", 200, nil, nil},
		{"conditional", "GET", "br", "", 304, map[string]string{"If-Modified-Since": stamp.Format(http.TimeFormat)}, nil},
		{"precondition", "GET", "br", "", 412, map[string]string{"If-Unmodified-Since": stamp.Add(-time.Hour).Format(http.TimeFormat)}, nil},
		{"identity range", "GET", "br", "", 206, map[string]string{"Range": "bytes=0-7"}, plain[:8]},
		{"identity refused range", "GET", "br, identity;q=0", "br", 200, map[string]string{"Range": "bytes=0-7"}, br},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := request(h, c.method, example, c.offer, c.extra)
			header := got.Header()
			if got.Code != c.status || header.Get("Content-Encoding") != c.want || header.Get("Vary") != "Accept-Encoding" || !bytes.Equal(got.Body.Bytes(), c.bytes) {
				t.Fatalf("status=%d enc=%q vary=%q body length=%d", got.Code, header.Get("Content-Encoding"), header.Get("Vary"), got.Body.Len())
			}
			if c.want == "br" && (header.Get("Content-Length") != fmt.Sprint(len(br)) || header.Get("Accept-Ranges") != "" || header.Get("Content-Range") != "" || !strings.Contains(header.Get("Content-Type"), "javascript")) {
				t.Fatalf("incorrect Brotli metadata: %v", header)
			}
		})
	}
	for _, path := range []string{brotliPath(example), brotliDir + "/manifest", brotliDir + "/"} {
		if w := request(h, "GET", path, "br", nil); w.Code != 404 {
			t.Fatalf("reserved artefact served: %d", w.Code)
		}
	}
	if w := request(h, "GET", "", "br", nil); w.Code != 200 || strings.Contains(w.Body.String(), privateDir) {
		t.Fatal("reserved root entry listed")
	}
	delete(assets, hiddenExample)
	if w := request(New(assets), "GET", example, "gzip, identity;q=0", nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), plain) {
		t.Fatal("no gzip and no explicit Brotli did not preserve legacy fallback")
	}
	assets[hiddenExample] = &fstest.MapFile{Data: z.Bytes()}
	corrupted := append([]byte(nil), br...)
	corrupted[0] ^= 1
	assets[brotliPath(example)] = &fstest.MapFile{Data: corrupted}
	if w := request(New(assets), "GET", example, "br,gzip", nil); w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("corrupt sidecar did not fall back")
	}
	delete(assets, brotliPath(example))
	if w := request(New(assets), "GET", example, "br", nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), plain) {
		t.Fatal("missing sidecar did not fall back")
	}
}

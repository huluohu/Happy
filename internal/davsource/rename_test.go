package davsource

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
)

func TestRenameNativeFileReviewAndReadback(t *testing.T) {
	const from = "审计 A.txt"
	const to = "审计 B.txt"
	const folder = "/archive/季度/"
	const tag = `"reviewed"`
	original := []byte{0, 2, 255, 42}
	for _, tc := range []struct {
		name, outcome string
		requests      []string
	}{
		{"rename", "", []string{"PROPFIND", "GET", "MOVE", "GET", "HEAD"}},
		{"occupied", "dav_source_rename_conflict", []string{"PROPFIND", "GET", "MOVE"}},
		{"source-changed", "dav_source_rename_conflict", []string{"PROPFIND", "GET", "MOVE"}},
		{"directory", "dav_source_revision_changed", []string{"PROPFIND"}},
		{"listed-target", "dav_source_rename_conflict", []string{"PROPFIND"}},
		{"wrong-content", "dav_source_checksum", []string{"PROPFIND", "GET"}},
		{"unconfirmed", "dav_source_write_unconfirmed", []string{"PROPFIND", "GET", "MOVE", "GET"}},
		{"redirect", "dav_source_write_unconfirmed", []string{"PROPFIND", "GET", "MOVE"}},
		{"invalid", "dav_source_input", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			files := map[string][]byte{folder + from: original}
			if tc.name == "occupied" {
				files[folder+to] = []byte("keep")
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, r.Method)
				if u, p, ok := r.BasicAuth(); !ok || u != "writer" || p != "fixture-only" {
					t.Error("wrong credentials")
					w.WriteHeader(403)
					return
				}
				if r.URL.Path != folder+from && r.URL.Path != folder+to && r.URL.Path != folder {
					t.Error("unexpected request path")
					w.WriteHeader(400)
					return
				}
				switch r.Method {
				case "PROPFIND":
					if r.URL.Path != folder || r.Header.Get("Depth") != "1" {
						t.Error("invalid collection request")
						w.WriteHeader(400)
						return
					}
					parent := (&url.URL{Path: folder}).EscapedPath()
					source := (&url.URL{Path: folder + from}).EscapedPath()
					row := func(path, prop string) string {
						return `<D:response><D:href>` + path + `</D:href><D:propstat><D:prop>` + prop + `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`
					}
					w.WriteHeader(207)
					kind := `<D:resourcetype/><D:getetag>"reviewed"</D:getetag>`
					if tc.name == "directory" {
						kind = `<D:resourcetype><D:collection/></D:resourcetype>`
					}
					entries := row(parent, `<D:resourcetype><D:collection/></D:resourcetype>`) + row(source, kind)
					if tc.name == "listed-target" {
						entries += row((&url.URL{Path: folder + to}).EscapedPath(), `<D:resourcetype/>`)
					}
					_, _ = w.Write([]byte(`<D:multistatus xmlns:D="DAV:">` + entries + `</D:multistatus>`))
				case "GET":
					data, ok := files[r.URL.Path]
					if !ok {
						w.WriteHeader(404)
						return
					}
					if r.URL.Path == folder+from {
						if r.Header.Get("If-Match") != tag {
							t.Error("missing source version")
						}
						w.Header().Set("ETag", tag)
					} else if tc.name == "unconfirmed" {
						data = []byte("incorrect")
					}
					_, _ = w.Write(data)
				case "MOVE":
					dest, err := url.Parse(r.Header.Get("Destination"))
					if err != nil || dest.Scheme != "https" || dest.Host != r.Host || dest.Path != folder+to || r.URL.Path != folder+from ||
						r.Header.Get("Overwrite") != "F" || r.Header.Get("If-Match") != tag || r.ContentLength != 0 {
						t.Error("unsafe MOVE request")
						w.WriteHeader(400)
						return
					}
					if tc.name == "redirect" {
						http.Redirect(w, r, "/unexpected", 307)
						return
					}
					if files[folder+to] != nil || tc.name == "source-changed" {
						w.WriteHeader(412)
						return
					}
					files[folder+to] = files[folder+from]
					delete(files, folder+from)
					w.WriteHeader(201)
				case "HEAD":
					if r.URL.Path != folder+from || files[r.URL.Path] != nil {
						t.Error("wrong removal check")
						w.WriteHeader(200)
						return
					}
					w.WriteHeader(404)
				default:
					t.Error("unexpected method")
				}
			}))
			defer server.Close()
			endpoint := server.URL + "/archive/"
			creds, err := NewCredentials(endpoint, "writer", "fixture-only", server.Certificate())
			if err != nil {
				t.Fatal(err)
			}
			want := sha256.Sum256(original)
			if tc.name == "wrong-content" {
				want = [32]byte{}
			}
			target := to
			if tc.name == "invalid" {
				target = "../outside"
			}
			err = RenameNativeFile(t.Context(), endpoint, []string{"季度"}, from, target, server.Certificate(), creds, want, tag, false)
			var got string
			if err != nil {
				got = err.Error()
			}
			mu.Lock()
			defer mu.Unlock()
			if got != tc.outcome || !slices.Equal(seen, tc.requests) {
				t.Fatalf("got %q and %v, wanted %q and %v", got, seen, tc.outcome, tc.requests)
			}
			if tc.name == "rename" && (files[folder+from] != nil || !bytes.Equal(files[folder+to], original)) {
				t.Fatal("rename did not preserve exact content")
			}
			if tc.name == "occupied" && (string(files[folder+to]) != "keep" || !bytes.Equal(files[folder+from], original)) {
				t.Fatal("a conflicting rename changed data")
			}
		})
	}
}

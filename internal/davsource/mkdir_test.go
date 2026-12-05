package davsource

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

func TestMakeNativeCollectionBoundedAndConfirmed(t *testing.T) {
	for _, tc := range []struct {
		name, leaf, want string
		code             int
		requests         []string
	}{
		{"created", "项目 A", "", 201, []string{"MKCOL", "PROPFIND"}},
		{"existing", "项目 A", "dav_source_collection_rejected", 405, []string{"MKCOL"}},
		{"parent-missing", "项目 A", "dav_source_collection_rejected", 409, []string{"MKCOL"}},
		{"redirect", "项目 A", "dav_source_write_unconfirmed", 307, []string{"MKCOL"}},
		{"not-confirmed", "项目 A", "dav_source_write_unconfirmed", 201, []string{"MKCOL", "PROPFIND"}},
		{"ambiguous", "%2f", "dav_source_input", 0, nil},
		{"escape", "..", "dav_source_input", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, r.Method)
				if u, p, ok := r.BasicAuth(); !ok || u != "writer" || p != "fixture-only" {
					t.Error("wrong writer")
					w.WriteHeader(403)
					return
				}
				switch r.Method {
				case "MKCOL":
					if r.URL.Path != "/archive/季度/项目 A/" || r.ContentLength != 0 {
						t.Error("unexpected creation request")
					}
					if tc.code == 307 {
						http.Redirect(w, r, "/unapproved", 307)
						return
					}
					w.WriteHeader(tc.code)
				case "PROPFIND":
					if r.URL.Path != "/archive/季度/" || r.Header.Get("Depth") != "1" {
						t.Error("unexpected verification request")
					}
					href := "/archive/%E5%AD%A3%E5%BA%A6/%E9%A1%B9%E7%9B%AE%20A/"
					if tc.name == "not-confirmed" {
						href = "/unrelated/"
					}
					w.WriteHeader(207)
					row := func(path string) string {
						return `<D:response><D:href>` + path + `</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`
					}
					_, _ = w.Write([]byte(`<D:multistatus xmlns:D="DAV:">` + row("/archive/%E5%AD%A3%E5%BA%A6/") + row(href) + `</D:multistatus>`))
				default:
					t.Error("unexpected method")
				}
			}))
			defer server.Close()
			endpoint := server.URL + "/archive/"
			credential, err := NewCredentials(endpoint, "writer", "fixture-only", server.Certificate())
			if err != nil {
				t.Fatal(err)
			}
			err = MakeNativeCollection(t.Context(), endpoint, []string{"季度"}, tc.leaf, server.Certificate(), credential, false)
			var got string
			if err != nil {
				got = err.Error()
			}
			mu.Lock()
			defer mu.Unlock()
			if got != tc.want || !slices.Equal(seen, tc.requests) {
				t.Fatalf("got %q and %v, expected %q and %v", got, seen, tc.want, tc.requests)
			}
		})
	}
}

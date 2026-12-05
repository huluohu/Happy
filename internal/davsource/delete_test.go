package davsource

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

func TestDeleteNativeFileChecksVersionAndAbsence(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		methods    []string
	}{
		{"deleted", "", []string{"PROPFIND", "GET", "DELETE", "HEAD"}},
		{"directory", "dav_source_revision_changed", []string{"PROPFIND"}},
		{"backup-revoked", "dav_source_checksum", []string{"PROPFIND", "GET"}},
		{"changed", "dav_source_revision_changed", []string{"PROPFIND", "GET", "DELETE"}},
		{"still-present", "dav_source_write_unconfirmed", []string{"PROPFIND", "GET", "DELETE", "HEAD"}},
		{"redirect", "dav_source_write_unconfirmed", []string{"PROPFIND", "GET", "DELETE"}},
		{"invalid", "dav_source_input", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tag = `"v2"`
			payload := []byte{0, 31, 255}
			exists := true
			var mu sync.Mutex
			var methods []string
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				methods = append(methods, r.Method)
				u, p, ok := r.BasicAuth()
				if !ok || u != "writer" || p != "owned-only" {
					t.Error("incorrect upstream custody")
					w.WriteHeader(403)
					return
				}
				if r.Method != "PROPFIND" && r.URL.Path != "/owned/报告 A.txt" {
					t.Error("unexpected path")
					w.WriteHeader(400)
					return
				}
				switch r.Method {
				case "PROPFIND":
					if r.URL.Path != "/owned/" || r.Header.Get("Depth") != "1" {
						t.Error("invalid listing")
					}
					kind := `<D:resourcetype/><D:getetag>"v2"</D:getetag>`
					if tc.name == "directory" {
						kind = `<D:resourcetype><D:collection/></D:resourcetype>`
					}
					row := func(href, prop string) string {
						return `<D:response><D:href>` + href + `</D:href><D:propstat><D:prop>` + prop + `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`
					}
					w.WriteHeader(207)
					_, _ = w.Write([]byte(`<D:multistatus xmlns:D="DAV:">` + row("/owned/", `<D:resourcetype><D:collection/></D:resourcetype>`) + row("/owned/%E6%8A%A5%E5%91%8A%20A.txt", kind) + `</D:multistatus>`))
				case "GET":
					if r.Header.Get("If-Match") != tag {
						t.Error("GET missing reviewed tag")
					}
					w.Header().Set("ETag", tag)
					_, _ = w.Write(payload)
				case "DELETE":
					if r.Header.Get("If-Match") != tag || r.ContentLength != 0 {
						t.Error("unsafe delete request")
						w.WriteHeader(400)
						return
					}
					if tc.name == "changed" {
						w.WriteHeader(412)
						return
					}
					if tc.name == "redirect" {
						http.Redirect(w, r, "/elsewhere", 307)
						return
					}
					exists = tc.name == "still-present"
					w.WriteHeader(204)
				case "HEAD":
					if !exists {
						w.WriteHeader(404)
					}
				default:
					t.Error("unexpected request")
					w.WriteHeader(405)
				}
			}))
			defer s.Close()
			endpoint := s.URL + "/owned/"
			c, err := NewCredentials(endpoint, "writer", "owned-only", s.Certificate())
			if err != nil {
				t.Fatal(err)
			}
			name := "报告 A.txt"
			if tc.name == "invalid" {
				name = "../escape"
			}
			calls := 0
			check := func() error {
				calls++
				if tc.name == "backup-revoked" && calls == 2 {
					return ErrChecksum
				}
				return nil
			}
			err = DeleteNativeFile(t.Context(), endpoint, nil, name, s.Certificate(), c, sha256.Sum256(payload), tag, check, false)
			got := ""
			if err != nil {
				got = err.Error()
			}
			mu.Lock()
			defer mu.Unlock()
			if got != tc.want || !slices.Equal(methods, tc.methods) || (tc.name == "deleted") == exists {
				t.Fatalf("got %q, %v, exists %v; expected %q, %v", got, methods, exists, tc.want, tc.methods)
			}
		})
	}
}

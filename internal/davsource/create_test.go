package davsource

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

func TestCreateNativeFileConditionalAndReadBack(t *testing.T) {
	raw := []byte{0, 42, 255, 10}
	want := sha256.Sum256(raw)
	for _, tc := range []struct {
		name     string
		sequence []string
		outcome  string
	}{
		{"created", []string{"HEAD", "PUT", "GET"}, ""},
		{"exists", []string{"HEAD"}, "dav_source_file_exists"},
		{"race", []string{"HEAD", "PUT"}, "dav_source_file_exists"},
		{"bad-readback", []string{"HEAD", "PUT", "GET"}, "dav_source_write_unconfirmed"},
		{"redirect", []string{"HEAD", "PUT"}, "dav_source_write_unconfirmed"},
		{"bad-digest", nil, "dav_source_checksum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			var stored []byte
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, r.Method)
				u, p, ok := r.BasicAuth()
				if !ok || u != "writer" || p != "fixture-only" || r.URL.Path != "/archive/季度/审计 Q4.txt" {
					t.Error("request escaped intended resource or did not use the bound writer")
					w.WriteHeader(403)
					return
				}
				switch r.Method {
				case "HEAD":
					if tc.name == "exists" {
						w.WriteHeader(200)
						return
					}
					w.WriteHeader(404)
				case "PUT":
					body, err := io.ReadAll(io.LimitReader(r.Body, 100))
					if err != nil || !bytes.Equal(body, raw) || r.Header.Get("If-None-Match") != "*" || r.ContentLength != int64(len(raw)) {
						t.Error("expected a single conditional binary create")
						w.WriteHeader(400)
						return
					}
					if tc.name == "race" {
						w.WriteHeader(412)
						return
					}
					if tc.name == "redirect" {
						http.Redirect(w, r, "/outside", 307)
						return
					}
					stored = body
					w.WriteHeader(201)
				case "GET":
					if tc.name == "bad-readback" {
						_, _ = w.Write([]byte("wrong"))
						return
					}
					_, _ = w.Write(stored)
				default:
					t.Error("unexpected method")
				}
			}))
			defer s.Close()
			endpoint := s.URL + "/archive/"
			credentials, err := NewCredentials(endpoint, "writer", "fixture-only", s.Certificate())
			if err != nil {
				t.Fatal(err)
			}
			digest := want
			if tc.name == "bad-digest" {
				digest = [32]byte{}
			}
			err = CreateNativeFile(t.Context(), endpoint, []string{"季度"}, "审计 Q4.txt", s.Certificate(), credentials, raw, digest, false)
			var outcome string
			if err != nil {
				outcome = err.Error()
			}
			mu.Lock()
			defer mu.Unlock()
			if outcome != tc.outcome || !slices.Equal(seen, tc.sequence) {
				t.Fatalf("got %v and %v; want %q and %v", err, seen, tc.outcome, tc.sequence)
			}
		})
	}
}

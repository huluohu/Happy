package davsource

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNativeDAVTreeKeepsApprovedRootAndCredentials(t *testing.T) {
	var calls atomic.Int32
	var unavailable atomic.Bool
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		user, password, ok := r.BasicAuth()
		if !ok || user != "reader" || password != "fixture-password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/archive/2026/审计 Q4/" && r.Method == "PROPFIND" && r.Header.Get("Depth") == "1":
			if unavailable.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(207)
			fmt.Fprint(w, `<d:multistatus xmlns:d="DAV:">`)
			for i, name := range []string{r.URL.EscapedPath(), r.URL.EscapedPath() + "report.txt"} {
				fmt.Fprint(w, "<d:response><d:href>")
				_ = xml.EscapeText(w, []byte(name))
				fmt.Fprint(w, "</d:href><d:propstat><d:prop><d:resourcetype>")
				if i == 0 {
					fmt.Fprint(w, "<d:collection/>")
				}
				fmt.Fprint(w, "</d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>")
			}
			fmt.Fprint(w, "</d:multistatus>")
		case r.URL.Path == "/archive/2026/审计 Q4/report.txt" && r.Method == "GET":
			fmt.Fprint(w, "fixture bytes: 回执")
		default:
			t.Errorf("unexpected source request: %s %s", r.Method, r.URL.EscapedPath())
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	root := s.URL + "/archive/"
	ca := s.Certificate()
	creds, err := NewNativeCredentials(root, "reader", "fixture-password", ca, false)
	if err != nil {
		t.Fatal(err)
	}
	good := []string{"2026", "审计 Q4"}
	entries, err := ListNativeFolder(t.Context(), root, good, ca, creds, false)
	if err != nil || len(entries) != 1 || entries[0] != (Entry{Name: "report.txt"}) {
		t.Fatalf("list: %+v, %v", entries, err)
	}
	got, err := ReadNativeFolderChild(t.Context(), root, good, "report.txt", ca, creds, false)
	if err != nil || string(got) != "fixture bytes: 回执" {
		t.Fatalf("read: %q, %v", got, err)
	}
	for _, invalid := range [][]string{{".."}, {"/archive"}, {"\\parent"}, {"%2e%2e"}, {"x%252fy"}, {""}, {strings.Repeat("a", 256)}, make([]string, 9)} {
		if _, err := ListNativeFolder(t.Context(), root, invalid, ca, creds, false); !errors.Is(err, ErrInput) {
			t.Fatalf("invalid folder %+v: %v", invalid, err)
		}
	}
	if _, err := ReadNativeFolderChild(t.Context(), root, good, "%2e%2e", ca, creds, false); !errors.Is(err, ErrInput) {
		t.Fatalf("ambiguous nested download: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("invalid choices contacted provider: %d", calls.Load())
	}
	unavailable.Store(true)
	if _, err := ListNativeFolder(t.Context(), root, good, ca, creds, false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failure represented as empty: %v", err)
	}
	unavailable.Store(false)
	if entries, err := ListNativeFolder(t.Context(), root, good, ca, creds, false); err != nil || len(entries) != 1 {
		t.Fatalf("recovery: %+v %v", entries, err)
	}
}

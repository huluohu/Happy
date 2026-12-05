package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOwnerEnrollmentStatusReturnsOnlyRecognizedModes(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{`{"kind":"bootstrap-token"}`, "owner_enrollment_required\n"},
		{`{"kind":"local-account"}`, "owner_enrolled_login_not_checked\n"},
		{`{"kind":"recovery"}`, "owner_recovery_required\n"},
		{`{"kind":"unknown"}`, ""},
		{`{"kind":"local-account","secret":"should-not-print"}`, ""},
		{strings.Repeat("x", 129), ""},
		{`{"kind":"local-account"}{}`, ""},
	} {
		var requests atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method != "GET" || r.URL.Path != "/api/auth/mode" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
				t.Error("unexpected request")
			}
			http.SetCookie(w, &http.Cookie{Name: "intent", Value: "do-not-print"})
			fmt.Fprintln(w, tc.raw)
		}))
		var out bytes.Buffer
		err := runOwnerEnrollmentStatus([]string{"--listen", strings.TrimPrefix(s.URL, "http://")}, &out)
		s.Close()
		if requests.Load() != 1 || (err != nil) != (tc.want == "") || out.String() != tc.want {
			t.Fatalf("response %q: got %q, %v; %d requests", tc.raw, out.String(), err, requests.Load())
		}
	}
}

func TestOwnerEnrollmentStatusRefusesRedirectAndMixedFlags(t *testing.T) {
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Add(1) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer redirect.Close()
	for _, args := range [][]string{
		{"--listen", strings.TrimPrefix(redirect.URL, "http://")},
		{"--listen", "192.0.2.1:16666"},
		{"--listen", "127.0.0.1:16666", "--data", "outside"},
		{"--listen", "127.0.0.1:16666", "--listen", "127.0.0.1:16666"},
		{},
	} {
		var out bytes.Buffer
		if err := runOwnerEnrollmentStatus(args, &out); err == nil || out.Len() != 0 {
			t.Fatal("did not refuse", args, err, out.String())
		}
	}
	if followed.Load() != 0 {
		t.Fatal("followed redirect")
	}
}

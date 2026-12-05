package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
)

type privateFolderTestNeverRead struct{ calls int }

func (b *privateFolderTestNeverRead) Read([]byte) (int, error) { b.calls++; return 0, io.EOF }
func TestPrivateMovedFolderHTTPIntendedContract(t *testing.T) {
	s, _ := wolHTTPServer(t)
	login := func(username string) (*http.Cookie, string) {
		t.Helper()
		req := func(method, path string, body io.Reader, c *http.Cookie) *httptest.ResponseRecorder {
			t.Helper()
			r := httptest.NewRequest(method, s.origin+path, body)
			r.Header.Set("Origin", s.origin)
			if body != nil {
				r.Header.Set("Content-Type", "application/json")
			}
			if c != nil {
				r.AddCookie(c)
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			return w
		}
		mode := req("GET", "/api/auth/mode", nil, nil)
		cs := mode.Result().Cookies()
		if mode.Code != 200 || len(cs) == 0 {
			t.Fatal("actual login intent failed", mode.Code)
		}
		b, _ := json.Marshal(map[string]string{"username": username, "password": "synthetic enrolled server fixture"})
		res := req("POST", "/api/login", bytes.NewReader(b), cs[0])
		c := res.Result().Cookies()
		if res.Code != 200 || len(c) == 0 {
			t.Fatal("actual login failed", res.Code)
		}
		state := req("GET", "/api/state", nil, c[0])
		var d struct{ SessionStamp string }
		if state.Code != 200 || json.Unmarshal(state.Body.Bytes(), &d) != nil || d.SessionStamp == "" {
			t.Fatal("no actual tracked session", state.Code)
		}
		return c[0], d.SessionStamp
	}
	owner, stamp := login("fixture-owner")
	viewer, vStamp := login("scoped-viewer")
	parent := "d-" + strings.Repeat("1", 32)
	here := "d-" + strings.Repeat("2", 32)
	file := "f-" + strings.Repeat("3", 32)
	dto := privateFolderNavigationView{3, 12, privateFolderNavigationRow{here, "Moved folder", 2}, parent, []privateFolderNavigationFile{{privateFolderNavigationRow{file, "owned.txt", 1}, 7}}}
	reads := 0
	read := func(ctx context.Context, p core.Principal, want string) (privateFolderNavigationView, error) {
		reads++
		if want != here || p.Role != "owner" || p.Scoped || p.IdentityEpoch == "" {
			return privateFolderNavigationView{}, errors.New("not authoritative")
		}
		return dto, nil
	}
	call := func(cookie *http.Cookie, ss string, versions []string, body io.Reader, selected privateFolderNavigationReader) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", s.origin+privateFolderNavigationPath+"?parent="+here, body)
		if body != nil {
			r.ContentLength = 1
		}
		for _, v := range versions {
			r.Header.Add(privateFolderProtocolHeader, v)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if ss != "" {
			r.Header.Set("X-Happy-Session", ss)
		}
		w := httptest.NewRecorder()
		s.privateFolderNavigation(w, r, selected)
		return w
	}
	for _, versions := range [][]string{nil, {"1"}, {"2"}, {"3", "3"}, {"3,2"}} {
		spy := new(privateFolderTestNeverRead)
		w := call(owner, stamp, versions, spy, read)
		if w.Code != 409 || spy.calls != 0 || reads != 0 || !strings.Contains(w.Body.String(), "files_protocol_incompatible") {
			t.Fatal("old contract accessed view/body", w.Code)
		}
	}
	if w := call(viewer, vStamp, []string{"3"}, nil, read); w.Code != 403 || reads != 0 {
		t.Fatal("non-owner reached read", w.Code)
	}
	if w := call(owner, "wrong", []string{"3"}, nil, read); w.Code != 403 || reads != 0 {
		t.Fatal("unbound cookie reached read", w.Code)
	}
	exact := call(owner, stamp, []string{"3"}, nil, read)
	want, _ := json.Marshal(dto)
	if exact.Code != 200 || reads != 1 || !bytes.Equal(exact.Body.Bytes(), want) || exact.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("actual HTTP projection differs", exact.Code)
	}
	duplicate := dto
	duplicate.Files = []privateFolderNavigationFile{dto.Files[0], dto.Files[0]}
	if w := call(owner, stamp, []string{"3"}, nil, func(context.Context, core.Principal, string) (privateFolderNavigationView, error) {
		return duplicate, nil
	}); w.Code != 503 || strings.Contains(w.Body.String(), "owned.txt") {
		t.Fatal("duplicate rows escaped", w.Code)
	}
	pending := call(owner, stamp, []string{"3"}, nil, func(context.Context, core.Principal, string) (privateFolderNavigationView, error) {
		return dto, errors.New("private pending evidence")
	})
	if pending.Code != 503 || strings.Contains(pending.Body.String(), "private pending") || strings.Contains(pending.Body.String(), "owned.txt") {
		t.Fatal("unavailable view leaked", pending.Code)
	}
	revoked := call(owner, stamp, []string{"3"}, nil, func(_ context.Context, p core.Principal, _ string) (privateFolderNavigationView, error) {
		s.gateway.RevokeAccountSession(p)
		return dto, nil
	})
	if revoked.Code != 403 || strings.Contains(revoked.Body.String(), "owned.txt") {
		t.Fatal("revoked-after-read response published data", revoked.Code)
	}
	req := httptest.NewRequest("GET", s.origin+privateFolderNavigationPath+"?parent="+here, nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code == 200 || strings.Contains(w.Body.String(), "owned.txt") {
		t.Fatal("default router exposed private staged v3 contract")
	}
}

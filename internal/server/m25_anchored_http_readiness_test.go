//go:build happy_m25_native_proof && (linux || darwin)

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
)

func TestM25AnchoredHTTPReadiness(t *testing.T) {
	base := os.Getenv("HAPPY_M25_ANCHORED_HTTP_FIXTURE")
	if base == "" {
		t.Skip("ordered fixture not requested")
	}
	data, trust := filepath.Join(base, "data"), filepath.Join(base, "trust")
	root, e := os.OpenRoot(trust)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	anchor := filepath.Join(trust, "m25-fresh-folder-anchor-v1.json")
	paths := []string{filepath.Join(data, "state.json"), filepath.Join(data, "private-files-v1", "index.json"), anchor}
	snapshot := func() [][]byte {
		all := make([][]byte, len(paths))
		for i, name := range paths {
			b, e := os.ReadFile(name)
			if e != nil {
				t.Fatal(e)
			}
			all[i] = b
		}
		return all
	}
	before := snapshot()
	host := "127.0.0.1:46031"
	origin := "http://" + host
	handler, close, e := newAnchoredReadyProof(t.Context(), root, data, host)
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	request := func(h http.Handler, method, path, body, stamp, protocol string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		if c != nil {
			r.AddCookie(c)
		}
		if stamp != "" {
			r.Header.Set("X-Happy-Session", stamp)
		}
		if protocol != "" {
			r.Header.Set(privateFolderProtocolHeader, protocol)
		}
		if method == "POST" {
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	read := func(c *http.Cookie, stamp, protocol string) *httptest.ResponseRecorder {
		return request(handler, "GET", anchoredReadyPath, "", stamp, protocol, c)
	}
	refuse := func(w *httptest.ResponseRecorder, status int) {
		if w.Code != status || strings.Contains(w.Body.String(), "namespace") {
			t.Fatal("invalid refusal", w.Code, status)
		}
	}
	refuse(read(nil, "", "3"), 403)
	login := func() (*http.Cookie, string) {
		mode := request(handler, "GET", "/api/auth/mode", "", "", "", nil)
		ci := mode.Result().Cookies()
		if mode.Code != 200 || len(ci) != 1 {
			t.Fatal("normal login intent", mode.Code)
		}
		authenticated := request(handler, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic persistent identity fixture"}`, "", "", ci[0])
		if authenticated.Code != 200 {
			t.Fatal("actual bound normal login", authenticated.Code)
		}
		var cookie *http.Cookie
		for _, c := range authenticated.Result().Cookies() {
			if c.Name == core.ManagementCookieName {
				cookie = c
			}
		}
		if cookie == nil {
			t.Fatal("management cookie missing")
		}
		state := request(handler, "GET", "/api/state", "", "", "", cookie)
		var projection struct {
			Session string `json:"sessionStamp"`
		}
		if state.Code != 200 || json.Unmarshal(state.Body.Bytes(), &projection) != nil || projection.Session == "" ||
			strings.Contains(state.Body.String(), "readiness") || strings.Contains(state.Body.String(), "fresh-v3-read-only") {
			t.Fatal("normal state altered", state.Code)
		}
		return cookie, projection.Session
	}
	c, stamp := login()
	c2, stamp2 := login()
	refuse(read(c, "", "3"), 403)
	refuse(read(c, stamp2, "3"), 403)
	refuse(read(c, stamp, "2"), 409)
	if got := read(c, stamp, "3"); got.Code != 200 || strings.TrimSpace(got.Body.String()) != `{"protocol":3,"mode":"read-only","namespace":{"id":"root","revision":1}}` ||
		got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("minimal anchored HTTP readiness failed", got.Code)
	}
	// Independently tamper with the owned fixture after login, before projection;
	// no private anchor data is ever part of the response.
	if e = os.WriteFile(anchor, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	refuse(read(c, stamp, "3"), 503)
	if e = os.WriteFile(anchor, before[2], 0600); e != nil {
		t.Fatal(e)
	}
	if got := request(handler, "POST", "/api/logout", "{}", stamp, "", c); got.Code != 200 {
		t.Fatal("logout", got.Code)
	}
	refuse(read(c, stamp, "3"), 403)
	if got := read(c2, stamp2, "3"); got.Code != 200 {
		t.Fatal("other exact live owner did not read", got.Code)
	}
	if got := request(handler, "GET", "/api/files", "", "", "", nil); got.Code != 404 {
		t.Fatal("legacy storage fallback present", got.Code)
	}
	close()
	close()
	refuse(read(c2, stamp2, "3"), 403)
	for i, next := range snapshot() {
		if !bytes.Equal(next, before[i]) {
			t.Fatal("HTTP changed owned bytes")
		}
	}
}

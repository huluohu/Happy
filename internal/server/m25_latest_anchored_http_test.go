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
	fb "happy.local/happy/internal/filebrowser"
)

func TestM25LatestAnchoredHTTP(t *testing.T) {
	base := os.Getenv("HAPPY_M25_LATEST_HTTP_FIXTURE")
	if base == "" {
		t.Skip("ordered fixture not requested")
	}
	data, trust := filepath.Join(base, "data"), filepath.Join(base, "trust")
	root, e := os.OpenRoot(trust)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	anchor := filepath.Join(trust, "m25-fresh-folder-head-v1.json")
	index := filepath.Join(data, "private-files-v1", "index.json")
	readBytes := func(p string) []byte {
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	var history core.LatestAnchoredProofHistory
	if json.Unmarshal(readBytes(filepath.Join(trust, "fixture-history.json")), &history) != nil {
		t.Fatal("owned history fixture invalid")
	}
	var head struct {
		Terminal fb.NativeCombinedMoveReceipt `json:"terminal"`
	}
	if json.Unmarshal(readBytes(anchor), &head) != nil {
		t.Fatal("owned terminal fixture invalid")
	}
	target := string(head.Terminal.Plan.Request.Folder)
	path := privateFolderNavigationPath + "?parent=" + target
	paths := []string{filepath.Join(data, "state.json"), index, anchor, filepath.Join(trust, "m25-fresh-folder-anchor-v1.json")}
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
	handler, close, e := newLatestAnchoredHTTP(t.Context(), root, data, host, history)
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
		return request(handler, "GET", path, "", stamp, protocol, c)
	}
	refuse := func(w *httptest.ResponseRecorder, status int) {
		if w.Code != status || strings.Contains(w.Body.String(), "folder") && strings.Contains(w.Body.String(), "files") {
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
	got := read(c, stamp, "3")
	var view privateFolderNavigationView
	if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &view) != nil || !view.valid(target) ||
		view.Generation != head.Terminal.Generation || view.Parent != string(head.Terminal.Plan.Request.To) ||
		len(view.Files) != 1 || view.Files[0].ID != history.Published.FileID || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("real latest read DTO", got.Code)
	}
	var shape map[string]json.RawMessage
	if json.Unmarshal(got.Body.Bytes(), &shape) != nil || len(shape) != 5 {
		t.Fatal("unexpected latest wire fields")
	}
	old := request(handler, "GET", path, `{"valid":"ordinary old body"}`, stamp, "2", c)
	refuse(old, 409)
	wrong := request(handler, "GET", privateFolderNavigationPath+"?parent="+string(head.Terminal.Plan.Request.From), "", stamp, "3", c)
	refuse(wrong, 503)
	for _, oldBytes := range [][]byte{history.Publication, readBytes(filepath.Join(trust, "fixture-genesis.json"))} {
		if e = os.WriteFile(index, oldBytes, 0600); e != nil {
			t.Fatal(e)
		}
		refuse(read(c, stamp, "3"), 503)
		if !bytes.Equal(readBytes(index), oldBytes) {
			t.Fatal("refusal changed physical predecessor")
		}
	}
	if e = os.WriteFile(index, before[1], 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(anchor, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	refuse(read(c, stamp, "3"), 503)
	if e = os.WriteFile(anchor, before[2], 0600); e != nil {
		t.Fatal(e)
	}
	if w := request(handler, "GET", "/api/files/folders/readiness", "", stamp, "3", c); w.Code != 404 {
		t.Fatal("empty readiness mounted on latest proof", w.Code)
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

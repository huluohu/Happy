package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"happy.local/happy/internal/iconlibrary"
	"happy.local/happy/internal/identity"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type iconMemoryFixture struct{ raw []byte }

func (m *iconMemoryFixture) Load() ([]byte, error) { return bytes.Clone(m.raw), nil }
func (m *iconMemoryFixture) Commit(v []byte) error { m.raw = bytes.Clone(v); return nil }
func (m *iconMemoryFixture) Close() error          { return nil }
func iconLogin(t *testing.T, s *Server, name string) *http.Cookie {
	t.Helper()
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	w := request(s, "POST", "/api/login", `{"username":"`+name+`","password":"synthetic enrolled server fixture"}`, intent)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	return w.Result().Cookies()[0]
}
func iconHTTPFixture(t *testing.T) (*Server, *iconlibrary.Store, *http.Cookie) {
	t.Helper()
	s := enrolledFixture(t, identity.Account{Username: "other-owner", DisplayName: "Other", Role: "owner"}, identity.Account{Username: "viewer", DisplayName: "Reader", Role: "viewer"})
	store, e := iconlibrary.Open(&iconMemoryFixture{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = store.Close() })
	s.icons, e = iconlibrary.NewHandler(store, "http://"+s.host, s.iconLease)
	if e != nil {
		t.Fatal(e)
	}
	return s, store, iconLogin(t, s, "fixture-owner")
}
func iconImport(t *testing.T, s *Server, c *http.Cookie) (iconlibrary.Plan, iconlibrary.Receipt) {
	t.Helper()
	data := base64.StdEncoding.EncodeToString([]byte(`<svg viewBox="0 0 24 24"><path d="M1 1 L2 2"/></svg>`))
	w := request(s, "POST", "/api/icons/preview", `{"version":0,"operation":"import","name":"Private icon","data":"`+data+`"}`, c)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var p iconlibrary.Plan
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	w = request(s, "POST", "/api/icons/execute", `{"planId":"`+p.ID+`","key":"icon-fixture-key-0001","confirm":true}`, c)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var receipt iconlibrary.Receipt
	_ = json.Unmarshal(w.Body.Bytes(), &receipt)
	return p, receipt
}
func TestIconHTTPCurrentIdentityAndPrivateImageBoundary(t *testing.T) {
	s, _, cookie := iconHTTPFixture(t)
	if w := request(s, "GET", "/api/icons", "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	p, _ := iconImport(t, s, cookie)
	path := "/api/icons/image?id=" + p.After.ID + "&hash=" + p.After.Hash
	w := request(s, "GET", path, "", cookie)
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Body.String())
	}
	other := iconLogin(t, s, "other-owner")
	if w = request(s, "GET", path, "", other); w.Code != 404 {
		t.Fatal("foreign owner image", w.Code)
	}
	w = request(s, "GET", "/api/icons", "", other)
	if w.Code != 200 || strings.Contains(w.Body.String(), "Private icon") {
		t.Fatal("foreign owner catalog")
	}
	viewer := iconLogin(t, s, "viewer")
	if w = request(s, "POST", "/api/icons/preview", `{"version":1,"operation":"delete","id":"`+p.After.ID+`"}`, viewer); w.Code != 403 {
		t.Fatal("viewer write", w.Code)
	}
	if w = request(s, "POST", "/api/logout", `{}`, cookie); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w = request(s, "GET", path, "", cookie); w.Code != 401 {
		t.Fatal("revoked image", w.Code)
	}
}
func TestIconHTTPSessionRecheckedAfterBodyAndUnknownModuleIsolated(t *testing.T) {
	s, store, c := iconHTTPFixture(t)
	reader, writer := io.Pipe()
	r := httptest.NewRequest("POST", "http://"+s.host+"/api/icons/preview", reader)
	r.AddCookie(c)
	r.Header.Set("Origin", "http://"+s.host)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.ServeHTTP(w, r); close(done) }()
	// The partial body is consumed before the live-session lease begins.
	_, e := writer.Write([]byte(`{"version":0,`))
	if e != nil {
		t.Fatal(e)
	}
	if out := request(s, "POST", "/api/logout", `{}`, c); out.Code != 200 {
		t.Fatal(out.Code)
	}
	_, _ = writer.Write([]byte(`"operation":"delete","id":"icon-absent"}`))
	_ = writer.Close()
	<-done
	if w.Code != 403 {
		t.Fatal("stale body authorized", w.Code, w.Body.String())
	}
	v, e := store.List(iconlibrary.Access{Subject: "fixture", Binding: "session", CanRead: true})
	if e != nil || v.Version != 0 {
		t.Fatal("stale request mutated", e)
	}
	s2 := enrolledFixture(t)
	c2 := iconLogin(t, s2, "fixture-owner")
	// Explicitly simulate the optional module's production initialization failure,
	// not a lower-custody successful store.
	s2.icons = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { problem(w, 503, "icon_storage_unavailable") })
	if out := request(s2, "GET", "/api/icons", "", c2); out.Code != 503 {
		t.Fatal(out.Code)
	}
	if out := request(s2, "GET", "/api/state", "", c2); out.Code != 200 {
		t.Fatal("optional module broke management", out.Code)
	}
}
func TestIconHTTPExactSessionOriginAndPlanReplacement(t *testing.T) {
	s, _, c := iconHTTPFixture(t)
	r := httptest.NewRequest("POST", "http://"+s.host+"/api/icons/preview", strings.NewReader(`{}`))
	r.AddCookie(c)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://foreign.test")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	r = httptest.NewRequest("GET", "http://"+s.host+"/api/icons", nil)
	r.AddCookie(c)
	r.Header.Set("X-Happy-Session", "old-session")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	p, receipt := iconImport(t, s, c)
	next := iconLogin(t, s, "fixture-owner")
	if w = request(s, "GET", "/api/icons/preview-image?planId="+p.ID, "", next); w.Code != 403 && w.Code != 404 {
		t.Fatal("old preview visible", w.Code)
	}
	w = request(s, "POST", "/api/icons/receipt", `{"planId":"`+p.ID+`","key":"icon-fixture-key-0001"}`, next)
	if w.Code != 200 || !strings.Contains(w.Body.String(), receipt.ID) {
		t.Fatal("same-owner receipt lost", w.Code)
	}
}

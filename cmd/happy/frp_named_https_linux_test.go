//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
)

const namedHTTPOrigin = "https://127.0.0.1:16666"
const namedHTTPPath = "/api/frp-peer/named-pair"

func newNamedHTTPAttestedServer(t *testing.T) *server.Server {
	t.Helper()
	return newNamedHTTPAttestedServerAt(t, namedHTTPOrigin)
}

func newNamedHTTPAttestedServerAt(t *testing.T, origin string) *server.Server {
	t.Helper()
	g := newOwnedFRPHTTPFixtureGateway(t)
	s, e := server.NewWithOrigin(g, "unused", origin, nil)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func newOwnedFRPHTTPFixtureGateway(t *testing.T) *core.Gateway {
	t.Helper()
	return seedOwnedFRPHTTPFixtureGateway(t, filepath.Join(t.TempDir(), "state.json"))
}

func seedOwnedFRPHTTPFixtureGateway(t *testing.T, path string) *core.Gateway {
	t.Helper()
	first, e := core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	first.Close()
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic named relay fixture password")
	if e != nil {
		t.Fatal(e)
	}
	b, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Owner", Role: "owner"}, v)
	if e != nil {
		t.Fatal(e)
	}
	for _, a := range []identity.Account{
		{Username: "fixture-viewer", DisplayName: "Viewer", Role: "viewer"},
		{Username: "fixture-admin", DisplayName: "Backup owner", Role: "owner"},
	} {
		b, e = b.Apply(b.Accounts()[0].ID, b.Version(), identity.Change{Operation: "create", Account: a, Verifier: v})
		if e != nil {
			t.Fatal(e)
		}
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var r map[string]json.RawMessage
	if e = json.Unmarshal(raw, &r); e != nil {
		t.Fatal(e)
	}
	r["schema"] = json.RawMessage("3")
	r["identity"], e = b.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	raw, e = json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	g, e := core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	return g
}

type namedHTTPActor struct {
	cookie         *http.Cookie
	session, owner string
}

func namedHTTPRequest(s *server.Server, actor namedHTTPActor, method, path, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, namedHTTPOrigin+path, strings.NewReader(body))
	if actor.cookie != nil {
		r.AddCookie(actor.cookie)
	}
	if actor.session != "" {
		r.Header.Set("X-Happy-Session", actor.session)
	}
	if actor.owner != "" {
		r.Header.Set("X-Happy-Owner", actor.owner)
	}
	if method == http.MethodPost {
		r.Header.Set("Origin", namedHTTPOrigin)
		r.Header.Set("Content-Type", "application/json")
	}
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func loginNamedHTTPActor(t *testing.T, s *server.Server, name string) namedHTTPActor {
	t.Helper()
	mode := namedHTTPRequest(s, namedHTTPActor{}, "GET", "/api/auth/mode", "", nil)
	if mode.Code != 200 || len(mode.Result().Cookies()) == 0 {
		t.Fatal("auth mode", mode.Code, mode.Body.String())
	}
	body := fmt.Sprintf(`{"username":%q,"password":"synthetic named relay fixture password"}`, name)
	login := namedHTTPRequest(s, namedHTTPActor{cookie: mode.Result().Cookies()[0]}, "POST", "/api/login", body, nil)
	if login.Code != 200 || len(login.Result().Cookies()) != 1 {
		t.Fatal("login", login.Code, login.Body.String())
	}
	a := namedHTTPActor{cookie: login.Result().Cookies()[0]}
	state := namedHTTPRequest(s, a, "GET", "/api/state", "", nil)
	var stamps struct{ SessionStamp, OwnerStamp string }
	if state.Code != 200 || json.Unmarshal(state.Body.Bytes(), &stamps) != nil || stamps.SessionStamp == "" || stamps.OwnerStamp == "" {
		t.Fatal("scope", state.Code, state.Body.String())
	}
	a.session, a.owner = stamps.SessionStamp, stamps.OwnerStamp
	return a
}
func TestNamedFRPActualHTTPSOwnerExactRetirement(t *testing.T) {
	s := newNamedHTTPAttestedServer(t)
	original := loginNamedHTTPActor(t, s, "fixture-owner")
	viewer := loginNamedHTTPActor(t, s, "fixture-viewer")
	admin := loginNamedHTTPActor(t, s, "fixture-admin")
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	binds := frpingress.PairBinding{Generation: [32]byte{1}, Services: [2]frpingress.ServiceBinding{
		{ID: [32]byte{2}, Route: frpingress.Route{Host: "a.frp.test", Backend: netip.MustParseAddrPort("127.0.0.1:17451")}},
		{ID: [32]byte{3}, Route: frpingress.Route{Host: "b.frp.test", Backend: netip.MustParseAddrPort("127.0.0.1:17452")}},
	}}
	aCtx, aCancel := context.WithCancel(t.Context())
	defer aCancel()
	bCtx, bCancel := context.WithCancel(t.Context())
	defer bCancel()
	ar := &visitorRun{id: [32]byte{4}, done: make(chan struct{}), cancel: aCancel}
	br := &visitorRun{id: [32]byte{5}, done: make(chan struct{}), cancel: bCancel}
	a := &managedFRPVisitor{ctx: t.Context(), role: "relay", profile: namedManagedFixtureProfile(t, "a.frp.test", 17451, "a", "b"), state: "running", revision: "rev-a", active: ar}
	b := &managedFRPVisitor{ctx: t.Context(), role: "relay", profile: namedManagedFixtureProfile(t, "b.frp.test", 17452, "c", "d"), state: "running", revision: "rev-b", active: br}
	if e := frpingress.Initialize(root, binds); e != nil {
		t.Fatal(e)
	}
	pair, e := openNamedManagedFRPRelayPair(t.Context(), root, binds, a, b)
	if e != nil {
		t.Fatal(e)
	}
	defer pair.close()
	s.ConfigureNamedFRP(&namedFRPManagement{entry: namedEntry{pair: pair, addr: netip.MustParseAddrPort("127.0.0.1:17450"), listener: t.Context()}})
	call := func(actor namedHTTPActor, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
		return namedHTTPRequest(s, actor, "POST", namedHTTPPath, body, edit)
	}
	check := func(code int, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != code {
			t.Fatalf("HTTP %d wanted %d, %s", w.Code, code, w.Body.String())
		}
	}
	rawPreview := `{"action":"preview-retirement","slot":"a","version":1}`
	preview := func(actor namedHTTPActor) string {
		t.Helper()
		w := call(actor, rawPreview, nil)
		check(200, w)
		var p server.NamedFRPControlResult
		if json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Status != "preview" || p.Preview == "" || p.Host != "a.frp.test" || p.OtherHost != "b.frp.test" {
			t.Fatal(w.Body.String())
		}
		return p.Preview
	}
	check(403, call(original, rawPreview, func(r *http.Request) { r.TLS = nil }))
	check(403, call(original, rawPreview, func(r *http.Request) { r.Header.Set("Origin", "https://evil.invalid") }))
	check(403, call(original, rawPreview, func(r *http.Request) { r.Header.Del("Origin") }))
	check(403, call(original, rawPreview, func(r *http.Request) { r.Header.Del("X-Happy-Owner") }))
	check(403, call(original, rawPreview, func(r *http.Request) { r.Header.Set("X-Happy-Session", viewer.session) }))
	check(403, call(viewer, rawPreview, nil))
	check(409, call(original, `{"action":"retire","slot":"a","confirm":true}`, nil))
	check(400, call(original, `{"action":"preview-retirement","slot":"a","version":1,"slot":"b"}`, nil))
	retire := func(actor namedHTTPActor, token string, confirmed bool) *httptest.ResponseRecorder {
		return call(actor, fmt.Sprintf(`{"action":"retire","slot":"a","preview":%q,"confirm":%t}`, token, confirmed), nil)
	}
	token := preview(original)
	check(409, retire(original, token, false))
	check(200, namedHTTPRequest(s, original, "POST", "/api/logout", `{}`, nil))
	check(403, retire(original, token, true))
	relogin := loginNamedHTTPActor(t, s, "fixture-owner")
	if relogin.session == original.session {
		t.Fatal("session stamp did not rotate")
	}
	wrongStamp := relogin
	wrongStamp.session = original.session
	check(403, retire(wrongStamp, token, true))
	check(409, retire(relogin, token, true))
	oldRun := preview(relogin)
	b.mu.Lock()
	br.id = [32]byte{6}
	b.mu.Unlock()
	w := retire(relogin, oldRun, true)
	check(200, w)
	if !strings.Contains(w.Body.String(), `"status":"unconfirmed"`) || strings.Contains(w.Body.String(), `"durable":true`) {
		t.Fatal("stale worker generation confirmed", w.Body.String())
	}
	rolePreview := preview(relogin)
	w = namedHTTPRequest(s, admin, "GET", "/api/account/list", "", nil)
	check(200, w)
	var list core.AccountsState
	if json.Unmarshal(w.Body.Bytes(), &list) != nil {
		t.Fatal(w.Body.String())
	}
	who := ""
	for _, a := range list.Accounts {
		if a.Username == "fixture-owner" {
			who = a.ID
		}
	}
	if who == "" {
		t.Fatal("role target unavailable")
	}
	w = namedHTTPRequest(s, admin, "POST", "/api/account/access-preview", fmt.Sprintf(`{"operation":"access","targetId":%q,"role":"viewer","disabled":false,"currentPassword":"synthetic named relay fixture password"}`, who), nil)
	check(200, w)
	var plan core.AccountPlan
	if json.Unmarshal(w.Body.Bytes(), &plan) != nil || plan.ID == "" {
		t.Fatal(w.Body.String())
	}
	w = namedHTTPRequest(s, admin, "POST", "/api/account/access-execute", fmt.Sprintf(`{"planId":%q,"key":"named-fixture-demotion","confirm":true}`, plan.ID), nil)
	check(200, w)
	check(403, retire(relogin, rolePreview, true))
	if _, version, retired := pair.retire.Snapshot(); version != 1 || retired != ([2]bool{}) || aCtx.Err() != nil || bCtx.Err() != nil {
		t.Fatal("negative requests changed original workers or journal")
	}
	go func() { <-aCtx.Done(); a.publishExit(ar, errFRPPeerManagedCanceled); close(ar.done) }()
	w = retire(admin, preview(admin), true)
	check(200, w)
	var result server.NamedFRPControlResult
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Status != "retired" ||
		!result.Durable || !result.Drained || !result.WorkerStopped || !result.SameSiblingObserved || bCtx.Err() != nil {
		t.Fatal("same owner scoped receipt unavailable", w.Body.String())
	}
	if _, version, retired := pair.retire.Snapshot(); version != 2 || retired != ([2]bool{true, false}) {
		t.Fatal("confirmed wrong slot")
	}
}

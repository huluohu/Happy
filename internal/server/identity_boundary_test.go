package server

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func enrolledFixture(t *testing.T, additional ...identity.Account) *Server {
	return enrolledFixtureOptions(t, core.OpenOptions{}, additional...)
}
func enrolledFixtureOptions(t *testing.T, options core.OpenOptions, additional ...identity.Account) *Server {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	g, e := core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
	v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic enrolled server fixture")
	if e != nil {
		t.Fatal(e)
	}
	b, e := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Fixture", Role: "owner"}, v)
	if e != nil {
		t.Fatal(e)
	}
	for _, account := range additional {
		b, e = b.Apply(b.Accounts()[0].ID, b.Version(), identity.Change{Operation: "create", Account: account, Verifier: v})
		if e != nil {
			t.Fatal(e)
		}
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var state map[string]json.RawMessage
	if e = json.Unmarshal(raw, &state); e != nil {
		t.Fatal(e)
	}
	state["schema"] = json.RawMessage("3")
	state["identity"], e = b.MarshalPrivate()
	if e != nil {
		t.Fatal(e)
	}
	raw, e = json.Marshal(state)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	g, e = core.OpenWithOptions(path, options)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	return New(g, "secret-local-token", "127.0.0.1:16666", nil)
}
func TestEnrolledStateRejectsBootstrapTokenLogin(t *testing.T) {
	s := enrolledFixture(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	w := request(s, "POST", "/api/login", `{"token":"secret-local-token"}`, intent)
	if w.Code != 401 || len(w.Result().Cookies()) != 0 {
		t.Fatal("bootstrap token activated enrolled identity", w.Code)
	}
}
func TestEnrolledStateRejectsStaleBootstrapSession(t *testing.T) {
	s := enrolledFixture(t)
	s.sessions["synthetic-stale-session"] = session{core.Principal{Actor: "local-owner", Session: "synthetic-stale-session", Role: "owner"}, time.Now().Add(time.Minute)}
	w := request(s, "GET", "/api/account/me", "", &http.Cookie{Name: core.ManagementCookieName, Value: "synthetic-stale-session"})
	if w.Code != 401 {
		t.Fatal("stale bootstrap session still authenticates", w.Code)
	}
}

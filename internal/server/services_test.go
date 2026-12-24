package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"happy.local/happy/internal/identity"
)

// readServices reads what the service pages are sent: the raw top-level keys
// and the services themselves.
func readServices(t *testing.T, s *Server, cookie *http.Cookie) (map[string]json.RawMessage, []map[string]any) {
	t.Helper()
	w := request(s, "GET", "/api/services", "", cookie)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("services: %d %v", w.Code, w.Header())
	}
	var raw map[string]json.RawMessage
	if e := json.Unmarshal(w.Body.Bytes(), &raw); e != nil {
		t.Fatal(e, w.Body.String())
	}
	var services []map[string]any
	if e := json.Unmarshal(raw["services"], &services); e != nil {
		t.Fatal(e, w.Body.String())
	}
	return raw, services
}

func TestServicesNeedASessionAndAreReadOnly(t *testing.T) {
	s := enrolledFixture(t)
	if w := request(s, "GET", "/api/services", "", nil); w.Code != 401 {
		t.Fatal("services without a session", w.Code)
	}
	owner, status := passwordSignIn(t, s, "}")
	if status != 200 {
		t.Fatal(status)
	}
	if w := request(s, "POST", "/api/services", `{}`, owner); w.Code != 405 {
		t.Fatal("services accepted a write", w.Code)
	}
}

func TestServicesListWhatThePrincipalMaySeeWithoutHistory(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-reader", DisplayName: "Synthetic reader", Role: "viewer", Scoped: true, ServiceNames: []string{"relay"}})
	owner, status := passwordSignIn(t, s, "}")
	if status != 200 {
		t.Fatal(status)
	}
	raw, services := readServices(t, s, owner)
	if string(raw["services"]) != "[]" || string(raw["canWrite"]) != "true" || string(raw["runtime"]) != "{}" {
		t.Fatalf("empty services: services=%s canWrite=%s runtime=%s", raw["services"], raw["canWrite"], raw["runtime"])
	}

	for i, spec := range []string{
		`{"kind":"tcp","name":"relay","listen":"127.0.0.1:18110","target":"127.0.0.1:19110","enabled":false}`,
		`{"kind":"udp","name":"lookup","listen":"127.0.0.1:18111","target":"127.0.0.1:19111","enabled":false}`,
	} {
		plan := request(s, "POST", "/api/preview", spec, owner)
		var created struct{ ID string }
		if plan.Code != 200 || json.Unmarshal(plan.Body.Bytes(), &created) != nil || created.ID == "" {
			t.Fatal("preview", plan.Code, plan.Body.String())
		}
		if w := request(s, "POST", "/api/execute", `{"planId":"`+created.ID+`","key":"services-once-`+string(rune('a'+i))+`","confirm":true}`, owner); w.Code != 200 {
			t.Fatal("execute", w.Code, w.Body.String())
		}
	}

	raw, services = readServices(t, s, owner)
	// The configuration and how it is doing, never the history that goes with it.
	for _, name := range []string{"jobs", "audit", "snapshots"} {
		if _, found := raw[name]; found {
			t.Fatalf("services carried %s", name)
		}
	}
	if string(raw["writeBlocked"]) != "false" || string(raw["version"]) == "0" {
		t.Fatalf("state: writeBlocked=%s version=%s", raw["writeBlocked"], raw["version"])
	}
	if len(services) != 2 || services[0]["name"] != "relay" || services[0]["kind"] != "tcp" || services[0]["listen"] != "127.0.0.1:18110" || services[0]["target"] != "127.0.0.1:19110" || services[0]["enabled"] != false || services[1]["kind"] != "udp" {
		t.Fatalf("services: %+v", services)
	}

	// A member with read access to one service sees that service and nothing else, and cannot write.
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	w := request(s, "POST", "/api/login", `{"username":"fixture-reader","password":"synthetic enrolled server fixture"}`, intent)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	raw, services = readServices(t, s, w.Result().Cookies()[0])
	if len(services) != 1 || services[0]["name"] != "relay" || string(raw["canWrite"]) != "false" {
		t.Fatalf("reader services: %+v canWrite=%s", services, raw["canWrite"])
	}
}

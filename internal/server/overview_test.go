package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"happy.local/happy/internal/identity"
)

type overviewReply struct {
	ObservedAt      json.RawMessage  `json:"observedAt"`
	PublicAddress   string           `json:"publicAddress"`
	PublicAddressAt json.RawMessage  `json:"publicAddressAt"`
	Services        []map[string]any `json:"services"`
	Jobs            []map[string]any `json:"jobs"`
	Attention       []map[string]any `json:"attention"`
	Counts          map[string]int   `json:"counts"`
}

func readOverview(t *testing.T, s *Server, cookie *http.Cookie) overviewReply {
	t.Helper()
	w := request(s, "GET", "/api/overview", "", cookie)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("overview: %d %v", w.Code, w.Header())
	}
	var reply overviewReply
	if e := json.Unmarshal(w.Body.Bytes(), &reply); e != nil {
		t.Fatal(e, w.Body.String())
	}
	return reply
}

func TestOverviewNeedsASessionAndIsReadOnly(t *testing.T) {
	s := enrolledFixture(t)
	if w := request(s, "GET", "/api/overview", "", nil); w.Code != 401 {
		t.Fatal("overview without a session", w.Code)
	}
	owner, status := passwordSignIn(t, s, "}")
	if status != 200 {
		t.Fatal(status)
	}
	if w := request(s, "POST", "/api/overview", `{}`, owner); w.Code != 405 {
		t.Fatal("overview accepted a write", w.Code)
	}
}

func TestOverviewSummarizesWhatTheOwnerSees(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "fixture-reader", DisplayName: "Synthetic reader", Role: "viewer", Scoped: true, ServiceNames: []string{"relay"}})
	owner, status := passwordSignIn(t, s, "}")
	if status != 200 {
		t.Fatal(status)
	}
	empty := readOverview(t, s, owner)
	if len(empty.Services) != 0 || len(empty.Jobs) != 0 || len(empty.Attention) != 0 || empty.PublicAddress != "" || len(empty.PublicAddressAt) != 0 || string(empty.ObservedAt) == "" {
		t.Fatalf("empty overview: %+v", empty)
	}

	plan := request(s, "POST", "/api/preview", `{"kind":"tcp","name":"relay","listen":"127.0.0.1:18110","target":"127.0.0.1:19110","enabled":false}`, owner)
	var created struct{ ID string }
	if plan.Code != 200 || json.Unmarshal(plan.Body.Bytes(), &created) != nil || created.ID == "" {
		t.Fatal("preview", plan.Code, plan.Body.String())
	}
	if w := request(s, "POST", "/api/execute", `{"planId":"`+created.ID+`","key":"overview-once","confirm":true}`, owner); w.Code != 200 {
		t.Fatal("execute", w.Code, w.Body.String())
	}

	full := readOverview(t, s, owner)
	if len(full.Services) != 1 || full.Services[0]["name"] != "relay" || full.Services[0]["kind"] != "tcp" || full.Services[0]["enabled"] != false || full.Services[0]["runtime"] != "stopped" || full.Services[0]["needsAttention"] != false {
		t.Fatalf("services: %+v", full.Services)
	}
	if len(full.Jobs) != 1 || full.Jobs[0]["status"] != "succeeded" || full.Jobs[0]["serviceName"] != "relay" {
		t.Fatalf("jobs: %+v", full.Jobs)
	}
	if len(full.Attention) != 0 || full.Counts["services"] != 1 || full.Counts["running"] != 0 || full.Counts["failedJobs"] != 0 {
		t.Fatalf("attention %v, counts %v", full.Attention, full.Counts)
	}
	if full.PublicAddress != "" || len(full.PublicAddressAt) != 0 {
		t.Fatal("an address was reported without an observation", full.PublicAddress)
	}

	// A member with read access to one service sees that service and nothing else.
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	w := request(s, "POST", "/api/login", `{"username":"fixture-reader","password":"synthetic enrolled server fixture"}`, intent)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	part := readOverview(t, s, w.Result().Cookies()[0])
	if len(part.Services) != 1 || part.Services[0]["name"] != "relay" || len(part.Jobs) != 1 || part.Counts["services"] != 1 {
		t.Fatalf("reader overview: %+v", part)
	}
}

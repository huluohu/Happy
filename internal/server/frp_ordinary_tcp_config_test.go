package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/identity"
)

type ordinaryConfigHTTPFixture struct {
	ordinaryTCPAuthorizedFixture
	writes atomic.Int32
}

func (*ordinaryConfigHTTPFixture) ConfigView() OrdinaryTCPConfigView {
	return OrdinaryTCPConfigView{Available: true, Revision: strings.Repeat("c", 32), Grants: []OrdinaryTCPConfigGrant{{ID: "alpha", RelayPort: 24442, TargetPort: 24451}}, Rows: []OrdinaryTCPConfigRow{}}
}

func (m *ordinaryConfigHTTPFixture) ReviewConfig(_ context.Context, c OrdinaryTCPConfigCommand) (OrdinaryTCPConfigPlan, error) {
	return OrdinaryTCPConfigPlan{ID: c.ID, Grant: c.Grant, Label: c.Label, Action: c.Action, Revision: c.Revision, Plan: strings.Repeat("b", 32)}, nil
}

func (m *ordinaryConfigHTTPFixture) ChangeConfig(_ context.Context, c OrdinaryTCPConfigCommand) (OrdinaryTCPConfigReceipt, error) {
	m.writes.Add(1)
	v := m.ConfigView()
	v.Rows = []OrdinaryTCPConfigRow{{ID: c.ID, Grant: c.Grant, Label: c.Label}}
	return OrdinaryTCPConfigReceipt{Applied: c.Plan, View: v}, nil
}

func TestOrdinaryTCPConfigHTTPSRequiresOwnerAndNeverAcceptsCredentialInput(t *testing.T) {
	s, owner, viewer := deviceHTTPSFixtureAccountsReview(t, []bool{false}, identity.Account{
		Username: "fixture-viewer", DisplayName: "Viewer", Role: "viewer",
	})
	m := &ordinaryConfigHTTPFixture{}
	s.ConfigureOrdinaryFRPTCP(m)
	path := ordinaryFRPTCPConfigPath
	if got := owner.call(t, path, nil); got.status != 403 {
		t.Fatal("anonymous request saw private capability inventory", got.status)
	}
	for name, client := range map[string]*deviceHTTPSClient{"fixture-owner": owner, "fixture-viewer": viewer} {
		if got := client.call(t, "/api/auth/mode", nil); got.status != 200 {
			t.Fatal(got.status)
		}
		if got := client.call(t, "/api/login", map[string]string{"username": name, "password": "synthetic enrolled server fixture"}); got.status != 200 {
			t.Fatal(got.status)
		}
		client.refresh(t)
	}
	if got := viewer.call(t, path, nil); got.status != 403 {
		t.Fatal("viewer reached owner wiring", got.status)
	}
	c := OrdinaryTCPConfigCommand{ID: "alpha", Grant: "alpha", Label: "Fixture", Action: "add", Revision: m.ConfigView().Revision}
	if got := owner.call(t, path, c); got.status != 400 {
		t.Fatal("unapproved write accepted", got.status)
	}
	injected := map[string]any{"id": "alpha", "grant": "alpha", "label": "Fixture", "action": "add", "revision": c.Revision,
		"confirm": false, "credentials": "/not-an-owner-input", "token": "not-accepted"}
	if got := owner.call(t, ordinaryFRPTCPConfigReviewPath, injected); got.status != 400 || strings.Contains(string(got.body), "not-accepted") {
		t.Fatal("credential input entered the API", got.status)
	}
	if m.writes.Load() != 0 {
		t.Fatal("denied route invoked a write")
	}
	got := owner.call(t, ordinaryFRPTCPConfigReviewPath, c)
	var plan OrdinaryTCPConfigPlan
	if got.status != 200 || json.Unmarshal(got.body, &plan) != nil || plan.Plan == "" {
		t.Fatal("owner review unavailable", got.status)
	}
	c.Confirm, c.Plan = true, plan.Plan
	if v := viewer.call(t, path, c); v.status != 403 || m.writes.Load() != 0 {
		t.Fatal("viewer consumed owner plan", v.status)
	}
	applied := owner.call(t, path, c)
	var receipt OrdinaryTCPConfigReceipt
	if applied.status != 200 || json.Unmarshal(applied.body, &receipt) != nil || receipt.Applied != plan.Plan || m.writes.Load() != 1 {
		t.Fatal("owner confirmed write not dispatched or receipt wrong", applied.status)
	}
}

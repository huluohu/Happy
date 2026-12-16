package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

type ordinaryTCPAuthorizedFixture struct {
	changes atomic.Int32
}

func (m *ordinaryTCPAuthorizedFixture) Views() []OrdinaryTCPView {
	return []OrdinaryTCPView{{ID: "alpha", Revision: strings.Repeat("a", 32), State: "running", RelayPort: 24441, TargetPort: 24451}}
}
func (m *ordinaryTCPAuthorizedFixture) Review(_ context.Context, c OrdinaryTCPCommand) (OrdinaryTCPReview, error) {
	return OrdinaryTCPReview{ID: c.ID, Revision: c.Revision, Action: c.Action, Plan: strings.Repeat("c", 32)}, nil
}
func (m *ordinaryTCPAuthorizedFixture) Change(_ context.Context, c OrdinaryTCPCommand) (OrdinaryTCPView, error) {
	m.changes.Add(1)
	return OrdinaryTCPView{ID: c.ID, Revision: strings.Repeat("b", 32), State: "stopped", RelayPort: 24441,
		TargetPort: 24451, StoppedFromRevision: c.Revision, ActionPlan: c.Plan, RelayPortObservation: "refused"}, nil
}

func TestOrdinaryTCPRouteRequiresCurrentOwnerAndExplicitConfirmation(t *testing.T) {
	s, owner, anonymous := deviceHTTPSFixture(t, false)
	m := &ordinaryTCPAuthorizedFixture{}
	s.ConfigureOrdinaryFRPTCP(m)
	path := ordinaryFRPTCPPath
	command := OrdinaryTCPCommand{ID: "alpha", Revision: strings.Repeat("a", 32), Action: "stop", Confirm: true}
	if got := anonymous.call(t, path, command); got.status != 403 {
		t.Fatal("anonymous input reached owner route", got.status)
	}
	if got := owner.call(t, "/api/auth/mode", nil); got.status != 200 {
		t.Fatal(got.status)
	}
	if got := owner.call(t, "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}); got.status != 200 {
		t.Fatal(got.status)
	}
	owner.refresh(t)
	if got := owner.callWithHeaders(t, path, command, map[string]string{"X-Happy-Owner": strings.Repeat("0", 64)}); got.status != 403 {
		t.Fatal("wrong owner reached controller", got.status)
	}
	unconfirmed := command
	unconfirmed.Confirm = false
	if got := owner.call(t, path, unconfirmed); got.status != 400 {
		t.Fatal("unconfirmed owner mutation accepted", got.status)
	}
	withSecret := map[string]any{"id": command.ID, "revision": command.Revision, "action": command.Action, "confirm": true, "token": "not-accepted"}
	if got := owner.call(t, path, withSecret); got.status != 400 || strings.Contains(string(got.body), "not-accepted") {
		t.Fatal("credential input entered the API", got.status)
	}
	if m.changes.Load() != 0 {
		t.Fatal("unapproved request dispatched")
	}
	if got := owner.call(t, path, command); got.status != 400 || m.changes.Load() != 0 {
		t.Fatal("confirmation without a server plan dispatched", got.status)
	}
	prepare := command
	prepare.Confirm = false
	recordedPlan := owner.call(t, ordinaryFRPTCPReviewPath, prepare)
	var plan OrdinaryTCPReview
	if recordedPlan.status != 200 || json.Unmarshal(recordedPlan.body, &plan) != nil || plan.Plan == "" || m.changes.Load() != 0 {
		t.Fatal("server not issuing an action review", recordedPlan.status)
	}
	command.Plan = plan.Plan
	record := owner.call(t, path, command)
	var receipt OrdinaryTCPView
	if record.status != 200 || json.Unmarshal(record.body, &receipt) != nil || receipt.StoppedFromRevision != command.Revision || receipt.ID != command.ID || receipt.ActionPlan != command.Plan || m.changes.Load() != 1 {
		t.Fatal("approved stop receipt was not bound", record.status, string(record.body))
	}
	if got := owner.call(t, path, nil); got.status != 200 || strings.Contains(string(got.body), "stoppedFromRevision") || m.changes.Load() != 1 {
		t.Fatal("status borrowed a mutation receipt", got.status)
	}
}

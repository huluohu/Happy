package server

import (
	"testing"

	"happy.local/happy/internal/core"
)

func TestExternalMCPOwnerGateRejectsOtherSessionsAndChangedProfiles(t *testing.T) {
	config := core.ExternalMCPConnection{State: "connected", RequireHappyApproval: true}
	owner := davRegistryIdentity{owner: "owner", epoch: "epoch", session: "first", version: 1}
	other := owner
	other.session = "next"
	one, two := [32]byte{1}, [32]byte{2}
	var g mcpExternalOwnerGate
	g.observe(config, one)
	if g.allowsAction("call", owner, one) || !g.allowsAction("authorize", owner, one) || !g.allowsAction("disconnect", owner, one) || g.allowsAction("revoke", owner, one) {
		t.Fatal("pre-approval routing error")
	}
	g.owner, g.granted, g.digest = owner, true, one
	for _, action := range []string{"call", "list", "resources", "resource-preview", "resource-read", "revoke"} {
		if !g.allowsAction(action, owner, one) || g.allowsAction(action, other, one) || g.allowsAction(action, owner, two) {
			t.Fatal("owner or digest scope widened", action)
		}
	}
	g.observe(core.ExternalMCPConnection{State: "connected"}, two)
	if !g.required || g.granted || g.allowsAction("call", owner, one) || g.allowsAction("call", owner, two) {
		t.Fatal("replacing a managed profile resurrected permission")
	}
	var restarted mcpExternalOwnerGate
	restarted.observe(config, one)
	if restarted.allowsAction("call", owner, one) {
		t.Fatal("a new process assumed authorization")
	}
}

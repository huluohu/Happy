//go:build linux && happy_managed_stcp_owner

package core

import (
	"testing"
	"time"
)

func TestManagedSTCPRecoveryRequiresIssuedLoginAfterExit(t *testing.T) {
	g, p := profileGateway(t)
	before := p.authority.created.Add(-time.Millisecond)
	if g.ManagedSTCPLoginAfter(p, before) {
		t.Fatal("unissued session")
	}
	issued, err := g.IssueManagementSession(p)
	if err != nil {
		t.Fatal(err)
	}
	if !g.ManagedSTCPLoginAfter(p, before) || g.ManagedSTCPLoginAfter(p, time.Time{}) ||
		g.ManagedSTCPLoginAfter(p, issued.CreatedAt) || g.ManagedSTCPLoginAfter(p, issued.CreatedAt.Add(time.Millisecond)) {
		t.Fatal("authentication boundary")
	}
	g.RevokeAccountSession(p)
	if g.ManagedSTCPLoginAfter(p, before) {
		t.Fatal("revoked session")
	}
}

//go:build linux

package main

import (
	"context"
	"strings"
	"testing"

	"happy.local/happy/internal/server"
)

func TestManagedFRPClientsKeepTwoServicesIndependent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	bin, digest := "/trusted/frpc", strings.Repeat("a", 64)
	group, err := openManagedFRPClients(ctx, dir, bin, digest, 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer group.Close()
	for i, p := range []server.FRPVisitorProfile{
		{RelayIP: "127.0.0.1", RelayPort: 17441, VisitorPort: 17444, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64)},
		{RelayIP: "127.0.0.1", RelayPort: 17442, VisitorPort: 17447, Token: strings.Repeat("d", 64), VisitorSecret: strings.Repeat("e", 64)},
		{RelayIP: "127.0.0.1", RelayPort: 17441, TargetPort: 17443, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64)},
		{RelayIP: "127.0.0.1", RelayPort: 17442, TargetPort: 17446, Token: strings.Repeat("d", 64), VisitorSecret: strings.Repeat("e", 64)},
	} {
		worker := group.workers[i]
		if err := worker.persist(p); err != nil {
			t.Fatal(err)
		}
		worker.profile = &p
		worker.state = "stopped"
	}
	a, b := group.slot(0), group.slot(1)
	ac, bc := group.slot(2), group.slot(3)
	command := func(slot *managedFRPClientSlot, action string, p server.FRPVisitorProfile) server.FRPVisitorCommand {
		return server.FRPVisitorCommand{Action: action, Confirm: true, Revision: slot.View().Revision, Profile: p}
	}
	dup := *group.workers[1].profile
	dup.VisitorPort = 17444
	if _, err := b.Change(command(b, "save", dup)); err == nil || err.Error() != "frp_visitor_port_in_use" {
		t.Fatalf("visitor port reused: %v", err)
	}
	bad := *group.workers[3].profile
	bad.TargetPort = 17444
	if _, err := bc.Change(command(bc, "save", bad)); err == nil || err.Error() != "frp_visitor_port_in_use" {
		t.Fatalf("connector can feed into visitor listener: %v", err)
	}
	bad = *group.workers[3].profile
	bad.RelayPort = 17441
	if _, err := bc.Change(command(bc, "save", bad)); err == nil || err.Error() != "frp_visitor_conflict" {
		t.Fatalf("same-role duplicate relay slot accepted: %v", err)
	}
	cross := command(a, "clear", server.FRPVisitorProfile{})
	if _, err := ac.Change(cross); err == nil || err.Error() != "frp_visitor_conflict" {
		t.Fatalf("cross-role revision accepted: %v", err)
	}
	if _, err := a.Change(cross); err != nil {
		t.Fatal(err)
	}
	group.Close()
	reopened, err := openManagedFRPClients(ctx, dir, bin, digest, 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for i, state := range []string{"unconfigured", "stopped", "stopped", "stopped"} {
		if v := reopened.slot(i).View(); v.State != state {
			t.Fatalf("slot %d state after reopening: %s", i, v.State)
		}
	}
}

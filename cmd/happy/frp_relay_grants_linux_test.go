//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/server"
)

func TestManagedFRPGrantRevocationSurvivesReopenAndCannotCrossSlots(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	digest := strings.Repeat("a", 64)
	a, b, err := openManagedFRPRelayPair(ctx, data, "/root-owned/frps", digest, 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer a.worker.Close()
	defer b.worker.Close()
	p := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 17441, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64)}
	q := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 17442, Token: strings.Repeat("d", 64), VisitorSecret: strings.Repeat("e", 64)}
	for _, saved := range []struct {
		m *managedFRPVisitor
		p server.FRPVisitorProfile
	}{{a.worker, p}, {b.worker, q}} {
		if err := saved.m.persist(saved.p); err != nil {
			t.Fatal(err)
		}
		saved.m.profile = &saved.p
		saved.m.state = "stopped"
	}
	cmd := func(m *pairedManagedFRPRelay, action string) server.FRPVisitorCommand {
		return server.FRPVisitorCommand{Action: action, Revision: m.View().Revision, Confirm: true}
	}
	change := cmd(b, "save")
	change.Profile = q
	change.Profile.RelayPort = p.RelayPort
	if _, err := b.Change(change); err == nil || err.Error() != "frp_visitor_port_in_use" {
		t.Fatalf("accepted duplicate endpoint: %v", err)
	}
	old := cmd(a, "revoke")
	bRunCtx, bCancel := context.WithCancel(ctx)
	defer bCancel()
	b.worker.active = &visitorRun{cancel: bCancel, done: make(chan struct{})}
	aRunCtx, aCancel := context.WithCancel(ctx)
	aDone := make(chan struct{})
	a.worker.active = &visitorRun{cancel: aCancel, done: aDone}
	go func() {
		<-aRunCtx.Done()
		a.worker.mu.Lock()
		a.worker.active = nil
		a.worker.state = "stopped"
		a.worker.mu.Unlock()
		close(aDone)
	}()
	v, err := a.Change(old)
	if err != nil || v.State != "revoked" || aRunCtx.Err() == nil || bRunCtx.Err() != nil {
		t.Fatalf("isolated revoke failed: %+v %v", v, err)
	}
	b.worker.active = nil
	if _, err = a.Change(old); err == nil || err.Error() != "frp_visitor_conflict" {
		t.Fatalf("stale revoke accepted: %v", err)
	}
	a.worker.Close()
	b.worker.Close()
	a, b, err = openManagedFRPRelayPair(ctx, data, "/root-owned/frps", digest, 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer a.worker.Close()
	defer b.worker.Close()
	if a.View().State != "revoked" || b.View().State != "stopped" || b.View().RelayPort != q.RelayPort {
		t.Fatal("reopen lost exact revoked/stopped state")
	}
	if _, err = a.Change(cmd(a, "start")); err == nil {
		t.Fatal("revoked profile started")
	}
	for _, m := range []*pairedManagedFRPRelay{a, b} {
		restore := cmd(m, "save")
		restore.Profile = p
		restore.Profile.RelayPort = 17448
		if _, err = m.Change(restore); err == nil || err.Error() != "frp_visitor_retired_key" {
			t.Fatalf("retired credentials accepted in another slot: %v", err)
		}
	}
}

func TestManagedFRPSharedRetiresBothServiceKeys(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	digest := strings.Repeat("a", 64)
	open := func() (*pairedManagedFRPRelay, *pairedManagedFRPRelay) {
		a, b, err := openManagedFRPRelayPair(ctx, dir, "/root-owned/frps", digest, 16666)
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}
	a, b := open()
	p := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 17441, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64),
		ServiceName: "camera", SecondServiceName: "files", SecondServiceSecret: strings.Repeat("d", 64)}
	if !validManagedFRPService("relay", p) || validManagedFRPService("visitor", p) {
		t.Fatal("shared mode accepted for wrong role")
	}
	other := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 17442, Token: strings.Repeat("e", 64), VisitorSecret: p.SecondServiceSecret}
	if !relaySharesKey(&p, &other) {
		t.Fatal("second key reused between relays")
	}
	if err := a.worker.persist(p); err != nil {
		t.Fatal(err)
	}
	a.worker.profile = &p
	a.worker.state = "stopped"
	v, err := a.Change(server.FRPVisitorCommand{Action: "revoke", Confirm: true, Revision: a.View().Revision})
	if err != nil || v.State != "revoked" {
		t.Fatalf("revoke: %s %v", v.State, err)
	}
	a.worker.Close()
	b.worker.Close()
	a, b = open()
	defer a.worker.Close()
	defer b.worker.Close()
	_, err = b.Change(server.FRPVisitorCommand{Action: "save", Confirm: true, Revision: b.View().Revision, Profile: other})
	if a.View().State != "revoked" || err == nil || err.Error() != "frp_visitor_retired_key" {
		t.Fatal("retired second key was reusable", err)
	}
}

func TestManagedFRPRelayRejectsAmbiguousRetirementJournalOnReopen(t *testing.T) {
	k := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{"valid", `{"version":1,"retired":{"` + k + `":true},"slots":[true,false]}`, true},
		{"duplicate field", `{"version":2,"version":1,"retired":{},"slots":[true,false]}`, false},
		{"duplicate retirement map", `{"version":1,"retired":{"` + k + `":true},"retired":{},"slots":[true,false]}`, false},
		{"duplicate digest", `{"version":1,"retired":{"` + k + `":false,"` + k + `":true},"slots":[true,false]}`, false},
		{"case alias", `{"version":1,"Retired":{"` + k + `":true},"slots":[true,false]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			if err := os.WriteFile(filepath.Join(d, frpRelayRetirementFile), []byte(tc.raw), 0600); err != nil {
				t.Fatal(err)
			}
			a, b, err := openManagedFRPRelayPair(t.Context(), d, "/root-owned/frps", strings.Repeat("b", 64), 16666)
			if err == nil {
				defer a.worker.Close()
				defer b.worker.Close()
			}
			if tc.valid {
				if err != nil || a.View().State != "revoked" || b.View().State != "unconfigured" {
					t.Fatalf("canonical journal not restored: %v", err)
				}
			} else if err == nil || err.Error() != "frp_visitor_storage_failed" {
				t.Fatalf("ambiguous journal result: %v", err)
			}
		})
	}
}
func TestManagedFRPDefiniteRetirementFailureKeepsCurrentRelay(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	digest := strings.Repeat("a", 64)
	open := func() (*pairedManagedFRPRelay, *pairedManagedFRPRelay) {
		t.Helper()
		a, b, err := openManagedFRPRelayPair(ctx, dir, "/root-owned/frps", digest, 16666)
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}
	a, b := open()
	p := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 17441, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64)}
	if err := a.worker.persist(p); err != nil {
		t.Fatal(err)
	}
	a.worker.profile = &p
	a.worker.state = "running"
	live, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	a.worker.active = &visitorRun{cancel: cancel, done: done}
	go func() {
		<-live.Done()
		a.worker.mu.Lock()
		a.worker.active = nil
		a.worker.state = "stopped"
		a.worker.mu.Unlock()
		close(done)
	}()
	defer b.worker.Close()
	defer a.worker.Close()

	// Close a distinct staging descriptor, without closing the live worker's
	// root. All possible writes now fail before any publication attempt.
	broken, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := broken.Close(); err != nil {
		t.Fatal(err)
	}
	a.pair.root = broken
	before := a.View()
	old := server.FRPVisitorCommand{Action: "revoke", Confirm: true, Revision: before.Revision}
	got, err := a.Change(old)
	if err == nil || err.Error() != "frp_visitor_storage_failed" ||
		got.State != "running" || got.Revision != before.Revision ||
		a.View().State != "running" || live.Err() != nil {
		t.Fatalf("definite failure was treated as retirement: state=%s, live=%v, error=%v", got.State, live.Err(), err)
	}

	fresh, sibling := open()
	defer fresh.worker.Close()
	defer sibling.worker.Close()
	if fresh.View().State != "stopped" || fresh.View().RelayPort != p.RelayPort {
		t.Fatalf("failed write changed the durable relay profile: state=%s", fresh.View().State)
	}
	fresh.worker.Close()
	sibling.worker.Close()

	a.pair.root = a.worker.root
	got, err = a.Change(old)
	if err != nil || got.State != "revoked" || live.Err() == nil || b.View().State != "unconfigured" {
		t.Fatalf("durable retry did not retire exact relay: state=%s, error=%v", got.State, err)
	}
	fresh, sibling = open()
	defer fresh.worker.Close()
	defer sibling.worker.Close()
	if fresh.View().State != "revoked" {
		t.Fatalf("durable retirement disappeared: state=%s", fresh.View().State)
	}
}

func TestManagedFRPCancelledAuthorityCannotDurablyRetireRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := t.TempDir()
	digest := strings.Repeat("a", 64)
	a, b, err := openManagedFRPRelayPair(ctx, dir, "/root-owned/frps", digest, 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer a.worker.Close()
	defer b.worker.Close()
	profile := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 17441, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64)}
	if err := a.worker.persist(profile); err != nil {
		t.Fatal(err)
	}
	a.worker.profile = &profile
	a.worker.state = "stopped"
	before := a.View()
	cancel()
	got, err := a.Change(server.FRPVisitorCommand{Action: "revoke", Confirm: true, Revision: before.Revision})
	if err == nil || err.Error() != "frp_visitor_unavailable" {
		t.Fatalf("cancelled management context returned %v", err)
	}
	fresh, sibling, err := openManagedFRPRelayPair(t.Context(), dir, "/root-owned/frps", digest, 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.worker.Close()
	defer sibling.worker.Close()
	if got.State != before.State || got.Revision != before.Revision || fresh.View().State != "stopped" || fresh.View().RelayPort != profile.RelayPort {
		t.Fatalf("unavailable operation changed the authorized relay: returned %s; reopened %s", got.State, fresh.View().State)
	}
}

//go:build linux

package main

import (
	"context"
	"happy.local/happy/internal/server"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
)

func TestManagedFRPVisitorStartsStoppedAndRejectsStaleControl(t *testing.T) {
	root := t.TempDir()
	m, err := openManagedFRPVisitor(context.Background(), root, "/trusted/frpc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 16666)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	v := m.View()
	if v.State != "unconfigured" || len(v.Revision) != 32 {
		t.Fatalf("unexpected view: %+v", v)
	}
	if _, err = m.Change(server.FRPVisitorCommand{Action: "start", Confirm: true, Revision: "old-request"}); err == nil || err.Error() != "frp_visitor_conflict" {
		t.Fatalf("stale accepted: %v", err)
	}
	if _, err = m.Change(server.FRPVisitorCommand{Action: "start", Confirm: true, Revision: v.Revision}); err == nil || err.Error() != "frp_visitor_unconfigured" {
		t.Fatalf("unconfigured started: %v", err)
	}
	if _, err = os.Stat(filepath.Join(root, managedFRPVisitorFile)); !os.IsNotExist(err) {
		t.Fatal("opening manager unexpectedly persisted credentials")
	}
}

func TestManagedFRPVisitorRefusesSymlinkedConfiguration(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "unowned")
	if err := os.WriteFile(outside, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, managedFRPVisitorFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := openManagedFRPVisitor(context.Background(), root, "/trusted/frpc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 16666); err == nil {
		t.Fatal("opened unowned configuration")
	}
}

func TestManagedFRPCloseJoinsConcurrentCallers(t *testing.T) {
	root := t.TempDir()
	m, err := openManagedFRPVisitor(context.Background(), root, "/unused/frpc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 16666)
	if err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		held := make(chan struct{})
		m.active = &visitorRun{cancel: cancel, done: held}
		first, second := make(chan struct{}), make(chan struct{})
		go func() { m.Close(); close(first) }()
		<-ctx.Done()
		go func() { m.Close(); close(second) }()

		synctest.Wait()
		select {
		case <-first:
			t.Error("first Close returned before worker joined")
		default:
		}
		select {
		case <-second:
			t.Error("concurrent Close returned before worker joined")
		default:
		}

		close(held)
		<-first
		<-second
		m.Close()
	})
	if _, err := m.root.Stat("."); err == nil {
		t.Error("Close returned without closing storage root")
	}
}

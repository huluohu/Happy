//go:build linux

package main

import (
	"context"
	"errors"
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

// Stop receipt authority is a worker/revision property, not a later state
// read. Only the existing worker's completion boundary is emulated here; no
// process, socket, profile write, or relay startup participates.
func TestManagedFRPStopReceiptTracksExactCanceledRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*managedFRPVisitor, *visitorRun)
	}{
		{"exact", func(m *managedFRPVisitor, r *visitorRun) { r.stopped = true }},
		{"replacement-same-visible-state", func(m *managedFRPVisitor, r *visitorRun) {
			r.stopped = true
			m.revision = "replaced"
		}},
		{"unrelated-exit", func(m *managedFRPVisitor, r *visitorRun) {}},
		{"closing", func(m *managedFRPVisitor, r *visitorRun) {
			r.stopped = true
			m.closeDone = make(chan struct{})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			run := &visitorRun{cancel: cancel, done: make(chan struct{})}
			m := &managedFRPVisitor{ctx: context.Background(), role: "visitor", state: "running", revision: "original", active: run}
			go func() {
				<-ctx.Done()
				m.mu.Lock()
				m.active, m.state = nil, "stopped"
				tc.mutate(m, run)
				m.mu.Unlock()
				close(run.done)
			}()
			v, err := m.Change(server.FRPVisitorCommand{Action: "stop", Confirm: true, Revision: "original"})
			if tc.name == "exact" {
				if err != nil || v.State != "stopped" || v.StoppedFromRevision != "original" || v.Revision == "original" {
					t.Fatalf("missing exact Stop receipt: %+v, %v", v, err)
				}
			} else if err == nil || err.Error() != "frp_visitor_stop_unconfirmed" || v.StoppedFromRevision != "" {
				t.Fatalf("superseded Stop gained a receipt: %+v, %v", v, err)
			}
			if latest := m.View(); latest.State != "stopped" || latest.StoppedFromRevision != "" {
				t.Fatalf("current state gained a mutation receipt: %+v", latest)
			}
		})
	}
}

func TestManagedFRPStopDoesNotRewriteEarlierWorkerExit(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		cause       error
	}{
		{"natural-exit", "failed", errors.New("frp_peer_exited_unexpectedly")},
		{"start-failed", "failed", errors.New("frp_peer_start_failed")},
		{"material-revoked", "revoked", errFRPPeerMaterialRevoked},
		{"selected-cancel", "stopped", errFRPPeerManagedCanceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			run := &visitorRun{cancel: cancel, done: make(chan struct{})}
			m := &managedFRPVisitor{ctx: context.Background(), role: "visitor", state: "running", revision: "original", active: run}
			go func() {
				// The cause is known before Stop; publisher cannot enter until
				// cancellation happens. The real publication path is exercised.
				cause := tc.cause
				<-ctx.Done()
				m.publishExit(run, cause)
				close(run.done)
			}()
			out, err := m.Change(server.FRPVisitorCommand{Action: "stop", Confirm: true, Revision: "original"})
			if tc.state == "stopped" {
				if err != nil || out.StoppedFromRevision != "original" {
					t.Fatalf("receipt %+v, %v", out, err)
				}
			} else if err == nil || err.Error() != "frp_visitor_stop_unconfirmed" || out.StoppedFromRevision != "" {
				t.Fatalf("false Stop receipt %+v, %v", out, err)
			}
			if got := m.View(); got.State != tc.state || got.StoppedFromRevision != "" {
				t.Fatalf("terminal state %+v", got)
			}
		})
	}
}

func TestManagedFRPWaitDistinguishesExitStopAndRevocation(t *testing.T) {
	signal := errors.New("synthetic kill wait status")
	for _, tc := range []struct {
		name, want                    string
		materialOK, completed, killOK bool
		exit                          error
	}{
		{"exit-ready", "frp_peer_exited_unexpectedly", true, true, true, nil},
		{"guard", "frp_peer_credentials_revoked", false, false, true, signal},
		{"cancel", "frp_peer_managed_canceled", true, false, true, signal},
		{"kill-lost", "frp_peer_stopped_unexpectedly", true, false, false, signal},
		{"natural-beats-kill", "frp_peer_exited_unexpectedly", true, false, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			result := make(chan error, 1)
			if tc.completed {
				result <- tc.exit
			}
			cancel()
			kills := 0
			err := waitManagedFRPPeerResult(ctx, result, nil, func() bool { return tc.materialOK }, func() error {
				kills++
				result <- tc.exit
				if !tc.killOK {
					return os.ErrProcessDone
				}
				return nil
			}, func(err error) bool { return err == signal })
			if err == nil || err.Error() != tc.want || tc.completed && kills != 0 {
				t.Fatalf("result %v kills %d", err, kills)
			}
		})
	}
}

// These checks precede certificate validation, interface discovery and binding.
// No credential, endpoint or process is used.
func TestManagedFRPVisitorChecksHTTP01OnSaveAndRestart(t *testing.T) {
	const a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	p := server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: 18481, VisitorPort: 18480, Token: a, VisitorSecret: b}
	m := &managedFRPVisitor{role: "visitor", binary: "/trusted/frpc", digest: a, managementPort: 16666,
		ctx: context.Background(), revision: "original", state: "stopped", profile: &p, http01: 18480}
	if err := m.validate(p, false); err != nil {
		t.Fatal("saved profile must remain readable", err)
	}
	for _, action := range []string{"save", "start"} {
		v, err := m.Change(server.FRPVisitorCommand{Action: action, Confirm: true, Revision: "original", Profile: p})
		if err == nil || err.Error() != "frp_visitor_port_in_use" || v.Revision != "original" || m.profile != &p || m.active != nil {
			t.Fatalf("%s changed a reserved profile: %v", action, err)
		}
	}
	m.role = "relay"
	p.RelayPort, p.VisitorPort = 18480, 0
	if err := m.validate(p, true); err == nil || err.Error() != "frp_visitor_port_in_use" {
		t.Fatalf("relay reservation: %v", err)
	}
	for _, ip := range []string{"0.0.0.0", "::", "::1", "::ffff:127.0.0.1"} {
		p.RelayIP = ip
		if err := m.validate(p, false); err == nil || err.Error() != "frp_visitor_invalid" {
			t.Fatalf("invalid relay address accepted: %s", ip)
		}
	}
}

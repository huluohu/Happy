package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/testfixture"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type fileSaveFunc func(diskState) error

func (f fileSaveFunc) Save(s diskState) error { return f(s) }
func fileInitPreview(t *testing.T, g *Gateway, p Principal) filebrowser.InitPlan {
	t.Helper()
	v, e := g.PreviewFileBrowserInitialization(p, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func fileInitKey() string { return "k-" + strings.Repeat("a", 32) }
func fileInitRun(t *testing.T, g *Gateway, p Principal) Job {
	t.Helper()
	v := fileInitPreview(t, g, p)
	j, e := g.ExecuteFileBrowserInitialization(p, v.ID, fileInitKey())
	if e != nil {
		t.Fatal(e)
	}
	return j
}
func fileInitRoot(g *Gateway) string { return filepath.Join(filepath.Dir(g.path), privateFileRootName) }

func TestFileInitializationGuardFirst(t *testing.T) {
	for _, point := range []string{"success", "guard-save", "create", "first_create", "index_write", "index_sync", "index_close", "directory_sync", "final-save"} {
		t.Run(point, func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			g.state.Version = 7
			g.state.AppliedVersion = 5
			plan := fileInitPreview(t, g, p)
			original := g.writer
			saves := 0
			creates := 0
			g.writer = fileSaveFunc(func(s diskState) error {
				saves++
				if saves == 1 {
					if _, e := os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
						t.Fatal("root before guard", e)
					}
					if s.PrivateFiles == nil || s.PrivateFiles.Phase != "initializing" || s.Version != 7 || s.AppliedVersion != 5 || s.Jobs[len(s.Jobs)-1].Version != 7 {
						t.Fatal("bad guard", s)
					}
				}
				if point == "guard-save" && saves == 1 || point == "final-save" && saves == 2 {
					return errors.New("synthetic Save failure")
				}
				return original.Save(s)
			})
			g.fileCreate = func(path string) (filebrowser.Storage, error) {
				creates++
				disk, e := load(g.path)
				if e != nil || disk.PrivateFiles == nil || disk.PrivateFiles.Phase != "initializing" {
					t.Fatal("side before durable guard", e)
				}
				if point == "create" {
					return nil, errors.New("synthetic create failure")
				}
				s, e := CreatePrivateFileStorage(path)
				if e == nil {
					s.(*privateFileStorage).fault = func(p string) error {
						if p == point {
							return errors.New("synthetic storage failure")
						}
						return nil
					}
				}
				return s, e
			}
			j, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey())
			if point == "success" {
				if e != nil || j.Status != "succeeded" || j.Code != "" || g.state.PrivateFiles.Phase != "ready" {
					t.Fatal(j, e)
				}
			} else {
				if e == nil {
					t.Fatal("missing failure", point)
				}
				if point == "guard-save" {
					if creates != 0 || !g.state.WriteBlocked {
						t.Fatal("uncertain guard created side")
					}
				} else if point != "final-save" {
					if g.state.Jobs[len(g.state.Jobs)-1].Status != "running" || g.state.PrivateFiles.Phase != "initializing" {
						t.Fatal("side failure hid unresolved")
					}
				}
			}
			kept := g.state.Jobs[len(g.state.Jobs)-1]
			if kept.ID == "" || kept.PlanID != plan.ID || kept.Digest != plan.Digest || kept.Version != 7 || g.state.Version != 7 || g.state.AppliedVersion != 5 {
				t.Fatal("original evidence lost", kept)
			}
			before := saves
			if _, e = g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); e == nil && point != "success" && point != "create" && point != "first_create" && point != "index_write" && point != "index_sync" && point != "index_close" && point != "directory_sync" {
				t.Fatal("unexpected execute success")
			}
			if saves != before {
				t.Fatal("replayed initialization")
			}
		})
	}
}
func TestFileInitializationMainSaveBarriers(t *testing.T) {
	for _, saveAt := range []int{1, 2} {
		t.Run(string(rune('0'+saveAt)), func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			plan := fileInitPreview(t, g, p)
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			releaseBarrier := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseBarrier)
			writer := g.writer
			n := 0
			g.writer = fileSaveFunc(func(s diskState) error {
				n++
				if n == saveAt {
					close(entered)
					<-release
				}
				return writer.Save(s)
			})
			done := make(chan error, 1)
			go func() { _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); done <- e }()
			<-entered
			if g.mu.TryLock() {
				g.mu.Unlock()
				t.Fatal("main Save did not serialize")
			}
			started, finished := make(chan struct{}), make(chan struct{})
			go func() { close(started); g.RevokeAccountSession(p); close(finished) }()

			<-started
			readStarted, loginStarted := make(chan struct{}), make(chan struct{})
			readDone, loginDone := make(chan error, 1), make(chan error, 1)
			go func() { close(readStarted); _, e := g.Snapshot(p); readDone <- e }()
			go func() {
				close(loginStarted)
				_, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "queued-file-login")
				loginDone <- e
			}()
			<-readStarted
			<-loginStarted
			select {
			case <-readDone:
				t.Fatal("state read escaped Save barrier")
			default:
			}
			select {
			case <-loginDone:
				t.Fatal("login escaped Save barrier")
			default:
			}
			select {
			case <-finished:
				t.Fatal("fabricated immediate revocation")
			default:
			}
			releaseBarrier()
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			<-finished
			<-readDone
			<-loginDone
			if g.CheckPrincipal(p) == nil {
				t.Fatal("revocation did not finish")
			}
		})
	}
}
func TestFileInitializationLatestStateFinalization(t *testing.T) {
	for _, change := range []string{"latest", "fence", "close", "guard", "job", "key"} {
		t.Run(change, func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			plan := fileInitPreview(t, g, p)
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			releaseBarrier := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseBarrier)
			g.fileCreate = func(path string) (filebrowser.Storage, error) {
				close(entered)
				<-release
				return CreatePrivateFileStorage(path)
			}
			done := make(chan error, 1)
			go func() { _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); done <- e }()
			<-entered
			// Prove actual writer progress before releasing create, rather than
			// treating an unrelated scheduler's transient lock as creator ownership.
			writer := fileInitializationProfileWriter(t, g, p, releaseBarrier)
			if e := awaitFileInitializationProfileWriter(writer); e != nil {
				t.Fatal("identity writer blocked by file creation", e)
			}
			select {
			case <-release:
				t.Fatal("identity writer completed only after releasing creator")
			default:
			}
			fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh-file-session")
			if e != nil {
				t.Fatal(e)
			}
			config, e := g.Preview(fresh, Spec{Name: "file-interleave", Listen: "127.0.0.1:31001", Target: "127.0.0.1:31002", Enabled: false})
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.Execute(fresh, config.ID, "intervening-config"); e != nil {
				t.Fatal(e)
			}
			g.RevokeAccountSession(p)
			g.mu.Lock()
			before := clone(g.state)
			own := g.state.PrivateFiles.JobID
			switch change {
			case "fence":
				g.state.WriteBlocked = true
			case "close":
				g.closed = true
			case "guard":
				g.state.PrivateFiles.StoreID = "fs-" + strings.Repeat("b", 32)
			case "job":
				for i := range g.state.Jobs {
					if g.state.Jobs[i].ID == own {
						g.state.Jobs[i].Digest = strings.Repeat("c", 64)
					}
				}
			case "key":
				g.state.Keys[p.Actor+":"+fileInitKey()] = NewID()
			}
			g.mu.Unlock()
			releaseBarrier()
			err := <-done
			g.mu.Lock()
			after := clone(g.state)
			if change == "close" {
				g.closed = false
			}
			g.mu.Unlock()
			if change == "latest" {
				if err != nil || after.PrivateFiles.Phase != "ready" {
					t.Fatal(err)
				}
				if after.Version != before.Version || after.AppliedVersion != before.AppliedVersion || after.Identity.Version() != before.Identity.Version() || !reflect.DeepEqual(after.Services, before.Services) || !reflect.DeepEqual(after.Snapshots, before.Snapshots) || !reflect.DeepEqual(after.Keys, before.Keys) {
					t.Fatal("overwrote intervening state")
				}
				for _, j := range before.Jobs {
					if j.ID != own {
						found := false
						for _, k := range after.Jobs {
							if reflect.DeepEqual(j, k) {
								found = true
							}
						}
						if !found {
							t.Fatal("lost intervening job")
						}
					}
				}
				if g.CheckPrincipal(p) == nil {
					t.Fatal("restored revoked authority")
				}
				j, e := g.FileBrowserInitializationReceipt(fresh, plan.ID)
				if e != nil || j.Version != plan.Version || j.Status != "succeeded" {
					t.Fatal(j, e)
				}
			} else if err == nil || g.state.PrivateFiles.Phase == "ready" {
				t.Fatal("published past mismatch", change)
			}
		})
	}
}
func TestFileInitializationReceiptOwnershipAndNoApprovalRecovery(t *testing.T) {
	g, p := fileInitializationGateway(t)
	j := fileInitRun(t, g, p)
	g.RevokeAccountSession(p)
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "another-file-session")
	if e != nil {
		t.Fatal(e)
	}
	got, e := g.FileBrowserInitializationReceipt(fresh, j.PlanID)
	if e != nil || got.ID != j.ID {
		t.Fatal(got, e)
	}
	if _, e = g.ExecuteFileBrowserInitialization(fresh, j.PlanID, "k-"+strings.Repeat("b", 32)); e == nil {
		t.Fatal("new key recovered approval")
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), fileInitKey()) || strings.Contains(string(raw), p.Actor) {
		t.Fatal("private key/actor leaked")
	}
}

func fileInitializationGateway(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g, e := Open(filepath.Join(localPrivateDir(t), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	if e = g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-file-session")
	if e != nil {
		t.Fatal(e)
	}
	return g, p
}

func TestFileInitializationUncertainRAMAndDisk(t *testing.T) {
	for _, at := range []int{1, 2} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("save-%d/after-%t", at, after), func(t *testing.T) {
				g, p := fileInitializationGateway(t)
				plan := fileInitPreview(t, g, p)
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				j, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey())
				if e == nil || j.Status != "unknown" || j.Code != "persistence_uncertain" || !g.state.WriteBlocked {
					t.Fatal(j, e)
				}
				if at == 1 {
					if _, e := os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
						t.Fatal("uncertain guard started side")
					}
				}
				if at == 2 && g.state.PrivateFiles.Phase != "ready" {
					t.Fatal("attempted latest RAM image discarded")
				}
				disk, e := load(g.path)
				if e != nil {
					t.Fatal(e)
				}
				if at == 1 && !after {
					if disk.PrivateFiles != nil {
						t.Fatal("invented disk guard")
					}
				} else {
					if disk.PrivateFiles == nil {
						t.Fatal("lost disk guard")
					}
					want := "running"
					if at == 2 && after {
						want = "succeeded"
					}
					if disk.Jobs[len(disk.Jobs)-1].Status != want {
						t.Fatal("disk evidence rewritten")
					}
				}
				g.Close()
				re, e := Open(g.path)
				if e != nil {
					t.Fatal(e)
				}
				defer re.Close()
				if at == 2 && after {
					if _, ok := re.fileBrowserReadyStoreLocked(); !ok {
						t.Fatal("durable final image not proved")
					}
				} else if re.state.PrivateFiles != nil {
					if re.state.PrivateFiles.Phase != "initializing" || re.state.Jobs[len(re.state.Jobs)-1].Code != "interrupted" {
						t.Fatal("reopen promoted unresolved")
					}
				}
			})
		}
	}
}
func TestFileInitializationPreAdmissionAndOwnerIsolation(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan := fileInitPreview(t, g, p)
	before := privateTestBytes(t, g.path)
	for _, bad := range []Principal{owner, {Actor: p.Actor, Session: "forged", Role: "owner"}, func() Principal { q := p; q.Scoped = true; return q }(), func() Principal { q := p; q.Role = "viewer"; return q }()} {
		if _, e := g.PreviewFileBrowserInitialization(bad, g.state.Version); e == nil {
			t.Fatal("unauthorized preview")
		}
		if _, e := g.ExecuteFileBrowserInitialization(bad, plan.ID, fileInitKey()); e == nil {
			t.Fatal("unauthorized execute")
		}
	}
	if _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, "bad-key"); e == nil {
		t.Fatal("bad key")
	}
	if len(g.state.Jobs) != 0 || !bytes.Equal(before, privateTestBytes(t, g.path)) {
		t.Fatal("pre-admission wrote")
	}
	if e := g.CancelFileBrowserInitialization(p, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); e == nil {
		t.Fatal("cancel recovered")
	}
	j := fileInitRun(t, g, p)
	other := p
	other.Actor = strings.Repeat("d", 64)
	scoped := g.scopeState(other, clone(g.state).State)
	for _, got := range scoped.Jobs {
		if got.ID == j.ID {
			t.Fatal("initializer leaked to other owner")
		}
	}
	if _, e := g.FileBrowserInitializationReceipt(other, j.PlanID); e == nil {
		t.Fatal("receipt trusted actor field")
	}
}
func TestFileInitializationConcurrentWriterFailures(t *testing.T) {
	for _, writer := range []string{"profile", "selective", "all-sessions", "config"} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", writer, after), func(t *testing.T) {
				g, p := fileInitializationGateway(t)
				self, e := g.IssueManagementSession(p)
				if e != nil {
					t.Fatal(e)
				}
				_ = self
				other, selected := issuedFixture(t, g, "selected-for-failure")
				_ = other
				init := fileInitPreview(t, g, p)
				entered, release := make(chan struct{}), make(chan struct{})
				var releaseOnce sync.Once
				releaseBarrier := func() { releaseOnce.Do(func() { close(release) }) }
				t.Cleanup(releaseBarrier)
				g.fileCreate = func(path string) (filebrowser.Storage, error) {
					close(entered)
					<-release
					return CreatePrivateFileStorage(path)
				}
				done := make(chan error, 1)
				go func() { _, e := g.ExecuteFileBrowserInitialization(p, init.ID, fileInitKey()); done <- e }()
				<-entered
				var account AccountPlan
				var config Plan
				switch writer {
				case "profile":
					account, e = g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "uncertain profile"}, "synthetic persistent identity fixture")
				case "selective":
					account, e = g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: selected.ID}, "synthetic persistent identity fixture")
				case "all-sessions":
					account, e = g.PreviewAccountChange(p, AccountDraft{Operation: "sessions", TargetID: p.Actor}, "synthetic persistent identity fixture")
				case "config":
					config, e = g.Preview(p, Spec{Name: "interleaved-failure", Listen: "127.0.0.1:31003", Target: "127.0.0.1:31004", Enabled: false})
				}
				if e != nil {
					releaseBarrier()
					<-done
					t.Fatal(e)
				}
				g.mu.Lock()
				g.writer = &failingWriter{path: g.path, at: 1, after: after}
				g.mu.Unlock()
				if writer == "config" {
					_, e = g.Execute(p, config.ID, "concurrent-failure")
				} else {
					_, e = g.ExecuteAccountChange(p, account.ID, "concurrent-failure")
				}
				if e == nil {
					t.Fatal("writer did not fail")
				}
				g.mu.Lock()
				before, _ := json.Marshal(g.state)
				g.mu.Unlock()
				releaseBarrier()
				if e := <-done; e == nil {
					t.Fatal("initializer passed writer fence")
				}
				g.mu.Lock()
				actual, _ := json.Marshal(g.state)
				g.mu.Unlock()
				if !bytes.Equal(before, actual) {
					t.Fatal("initializer overwrote failed writer evidence")
				}
			})
		}
	}
}

// fileInitReleaseOnCleanup captures the original channel even if its fixture
// field is cleared later. Register after gateway cleanup so LIFO releases first.
func fileInitReleaseOnCleanup(t *testing.T, release chan struct{}) func() {
	t.Helper()
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	return unblock
}

func TestFileInitializationBarrierCleanup(t *testing.T) {
	for _, normal := range []bool{false, true} {
		t.Run(fmt.Sprint(normal), func(t *testing.T) {
			release := make(chan struct{})
			original := release
			// Model the previously registered gateway cleanup without blocking
			// the test indefinitely if release ordering regresses.
			t.Cleanup(func() {
				select {
				case <-original:
				default:
					t.Error("barrier still held when gateway cleanup starts")
				}
			})
			unblock := fileInitReleaseOnCleanup(t, release)
			release = nil
			if normal {
				unblock()
				unblock()
			}
			// Early return models a failure before normal release; cleanup must
			// use the captured channel, and must not double-close after success.
		})
	}
}

func TestFileInitializationDurableRevocationAndNetworkInterleavings(t *testing.T) {
	for _, revoke := range []string{"selective", "all"} {
		t.Run(revoke, func(t *testing.T) {
			f := newWOLFixture()
			f.entered = make(chan struct{})
			f.release = make(chan struct{})
			g, p := wolGateway(t, f)
			releaseWOL := fileInitReleaseOnCleanup(t, f.release)
			if e := os.Chmod(filepath.Dir(g.path), 0700); e != nil {
				t.Fatal(e)
			}
			if _, e := g.IssueManagementSession(p); e != nil {
				t.Fatal(e)
			}
			fresh, _ := issuedFixture(t, g, "surviving-interleave")
			saveWOL(t, g, p, wolSpec())
			peer, e := testfixture.NewSTUNPeer("udp4")
			if e != nil {
				t.Fatal(e)
			}
			defer peer.Close()
			peer.SetMode("drop")
			saveWOL(t, g, p, Spec{Kind: "stun", Name: "file-stun", Enabled: true, STUN: &STUNConfig{Server: peer.Address(), TimeoutMS: 3000, Attempts: 1}})
			wp, e := g.PreviewWOLSend(p, wolSpec().Name, "")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.ExecuteWOLSend(p, wp.ID, "before-file-wol"); e != nil {
				t.Fatal(e)
			}
			<-f.entered
			sp, e := g.PreviewSTUNProbe(p, "file-stun")
			if e != nil {
				t.Fatal(e)
			}
			sj, e := g.ExecuteSTUNProbe(p, sp.ID, "before-file-stun")
			if e != nil {
				t.Fatal(e)
			}
			init := fileInitPreview(t, g, p)
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			releaseBarrier := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseBarrier)
			g.fileCreate = func(path string) (filebrowser.Storage, error) {
				close(entered)
				<-release
				return CreatePrivateFileStorage(path)
			}
			done := make(chan error, 1)
			go func() { _, e := g.ExecuteFileBrowserInitialization(p, init.ID, fileInitKey()); done <- e }()
			<-entered
			releaseWOL()
			g.wolWorkers.Wait()
			f.entered = nil
			f.release = nil
			if e = g.CancelSTUNProbe(p, sj.ID); e != nil {
				t.Fatal(e)
			}
			g.stunWorkers.Wait()
			// New workers still admit and finish while the initializer owns no network slot.
			peer.SetMode("respond")
			wp, e = g.PreviewWOLSend(p, wolSpec().Name, "")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.ExecuteWOLSend(p, wp.ID, "during-file-wol"); e != nil {
				t.Fatal(e)
			}
			g.wolWorkers.Wait()
			sp, e = g.PreviewSTUNProbe(p, "file-stun")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.ExecuteSTUNProbe(p, sp.ID, "during-file-stun"); e != nil {
				t.Fatal(e)
			}
			g.stunWorkers.Wait()
			var rp AccountPlan
			if revoke == "selective" {
				rp, e = g.PreviewSelectiveSessions(p, SessionRevokeDraft{TargetID: p.Actor, Mode: "one", SessionID: p.authority.label}, "synthetic persistent identity fixture")
			} else {
				rp, e = g.PreviewAccountChange(p, AccountDraft{Operation: "sessions", TargetID: p.Actor}, "synthetic persistent identity fixture")
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.ExecuteAccountChange(p, rp.ID, "durable-revoke"); e != nil {
				t.Fatal(e)
			}
			if g.CheckPrincipal(p) == nil {
				t.Fatal("session not revoked")
			}
			if revoke == "all" {
				fresh, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "after-all-revoke")
				if e != nil {
					t.Fatal(e)
				}
			}
			g.mu.Lock()
			before := clone(g.state)
			g.mu.Unlock()
			releaseBarrier()
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			g.mu.Lock()
			afterState := clone(g.state)
			g.mu.Unlock()
			if before.Version != afterState.Version || before.AppliedVersion != afterState.AppliedVersion || !reflect.DeepEqual(before.Keys, afterState.Keys) || before.Identity.Version() != afterState.Identity.Version() {
				t.Fatal("lost latest state")
			}
			for _, j := range before.Jobs {
				if j.Operation != fileInitializeOperation {
					found := false
					for _, k := range afterState.Jobs {
						if reflect.DeepEqual(j, k) {
							found = true
						}
					}
					if !found {
						t.Fatal("lost concurrent terminal", j.Operation)
					}
				}
			}
			j, e := g.FileBrowserInitializationReceipt(fresh, init.ID)
			if e != nil || j.Version != init.Version || j.Status != "succeeded" {
				t.Fatal(j, e)
			}
		})
	}
}

func TestFileInitializationIndexBarrierLatestState(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan := fileInitPreview(t, g, p)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseBarrier := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseBarrier)
	g.fileCreate = func(path string) (filebrowser.Storage, error) {
		s, e := CreatePrivateFileStorage(path)
		if e == nil {
			s.(*privateFileStorage).fault = func(point string) error {
				if point == "index_sync" {
					close(entered)
					<-release
				}
				return nil
			}
		}
		return s, e
	}
	done := make(chan error, 1)
	go func() { _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); done <- e }()
	<-entered
	if !g.mu.TryLock() {
		t.Fatal("index Sync held identity lock")
	}
	g.mu.Unlock()
	change, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "index-barrier profile"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, change.ID, "during-index"); e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	before := clone(g.state)
	g.mu.Unlock()
	releaseBarrier()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if before.Identity.Version() != g.state.Identity.Version() || before.Version != g.state.Version || !reflect.DeepEqual(before.Keys, g.state.Keys) {
		t.Fatal("index finalization lost writer")
	}
}

func TestFileInitializationOwnGuardDetached(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan := fileInitPreview(t, g, p)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseBarrier := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseBarrier)
	g.fileCreate = func(path string) (filebrowser.Storage, error) {
		close(entered)
		<-release
		return CreatePrivateFileStorage(path)
	}
	done := make(chan error, 1)
	go func() { _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); done <- e }()
	<-entered
	g.mu.Lock()
	g.state.PrivateFiles.StoreID = "fs-" + strings.Repeat("b", 32)
	g.mu.Unlock()
	releaseBarrier()
	if e := <-done; e == nil {
		t.Fatal("expected guard aliased authoritative RAM")
	}
	if g.state.PrivateFiles.Phase == "ready" {
		t.Fatal("changed own guard published")
	}
}
func TestFileInitializationCannotOverwriteUnmatchedKey(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan := fileInitPreview(t, g, p)
	g.state.Keys[p.Actor+":"+fileInitKey()] = NewID()
	if _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); e == nil {
		t.Fatal("overwrote retained unmatched key")
	}
	if g.state.PrivateFiles != nil {
		t.Fatal("guard admitted on reused key")
	}
}

func TestFileInitializationNetworkCompletionSaveFailures(t *testing.T) {
	for _, operation := range []string{"wol", "stun"} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", operation, after), func(t *testing.T) {
				f := newWOLFixture()
				f.entered = make(chan struct{})
				f.release = make(chan struct{})
				g, p := wolGateway(t, f)
				if e := os.Chmod(filepath.Dir(g.path), 0700); e != nil {
					t.Fatal(e)
				}
				var networkRelease sync.Once
				releaseNetwork := func() { networkRelease.Do(func() { close(f.release) }) }
				t.Cleanup(releaseNetwork)
				var networkJob Job
				if operation == "wol" {
					saveWOL(t, g, p, wolSpec())
					plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
					if e != nil {
						t.Fatal(e)
					}
					networkJob, e = g.ExecuteWOLSend(p, plan.ID, "completion-failure")
					if e != nil {
						t.Fatal(e)
					}
					<-f.entered
				} else {
					peer, e := testfixture.NewSTUNPeer("udp4")
					if e != nil {
						t.Fatal(e)
					}
					defer peer.Close()
					peer.SetMode("drop")
					saveWOL(t, g, p, Spec{Kind: "stun", Name: "file-stun", Enabled: true, STUN: &STUNConfig{Server: peer.Address(), TimeoutMS: 3000, Attempts: 1}})
					plan, e := g.PreviewSTUNProbe(p, "file-stun")
					if e != nil {
						t.Fatal(e)
					}
					networkJob, e = g.ExecuteSTUNProbe(p, plan.ID, "completion-failure")
					if e != nil {
						t.Fatal(e)
					}
				}
				init := fileInitPreview(t, g, p)
				entered, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				releaseInit := func() { once.Do(func() { close(release) }) }
				t.Cleanup(releaseInit)
				g.fileCreate = func(path string) (filebrowser.Storage, error) {
					close(entered)
					<-release
					return CreatePrivateFileStorage(path)
				}
				done := make(chan error, 1)
				go func() { _, e := g.ExecuteFileBrowserInitialization(p, init.ID, fileInitKey()); done <- e }()
				<-entered
				g.mu.Lock()
				g.writer = &failingWriter{path: g.path, at: 1, after: after}
				g.mu.Unlock()
				if operation == "wol" {
					releaseNetwork()
					g.wolWorkers.Wait()
				} else {
					if e := g.CancelSTUNProbe(p, networkJob.ID); e != nil {
						t.Fatal(e)
					}
					g.stunWorkers.Wait()
				}
				g.mu.Lock()
				fenced := g.state.WriteBlocked
				before, e := json.Marshal(g.state)
				g.mu.Unlock()
				if e != nil || !fenced {
					t.Fatal("network completion did not fence", e)
				}
				releaseInit()
				if e := <-done; e == nil {
					t.Fatal("initializer crossed network completion fence")
				}
				g.mu.Lock()
				actual, e := json.Marshal(g.state)
				_, ready := g.fileBrowserReadyStoreLocked()
				g.mu.Unlock()
				if e != nil || ready || !bytes.Equal(before, actual) {
					t.Fatal("initializer changed failed network evidence", e)
				}
			})
		}
	}
}

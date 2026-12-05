package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/filebrowser"
)

func rcloneInstallation(t *testing.T) RcloneInstallation {
	t.Helper()
	p := os.Getenv("HAPPY_RCLONE_BINARY")
	sha := os.Getenv("HAPPY_RCLONE_APPROVED_SHA256")
	if !filepath.IsAbs(p) || len(sha) != 64 {
		t.Skip("provision official checksum-verified component")
	}
	return RcloneInstallation{BinaryPath: p, SHA256: sha, Provenance: "official Go registry github.com/rclone/rclone@v1.76.0 + sum.golang.org"}
}
func rcloneCoreFixture(t *testing.T) (*Gateway, Principal, filebrowser.Item) {
	t.Helper()
	install := rcloneInstallation(t)
	g, p, s := fileLiveGateway(t)
	a := fileGrant(t, g, p)
	item := crashPublish(t, s, a, "owned-source.txt", []byte("actual filebrowser custody to real rclone"), 77).After
	if e := g.ConfigureRcloneComponent(context.Background(), install); e != nil {
		t.Fatal(e)
	}
	return g, p, item
}
func rcloneRequest(g *Gateway, item filebrowser.Item) RcloneCopyRequest {
	return RcloneCopyRequest{Version: g.state.Version, File: filebrowser.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256}}
}
func awaitRclone(t *testing.T, g *Gateway, p Principal, id string) Job {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		j, e := g.RcloneReceipt(p, id)
		if e != nil {
			t.Fatal(e)
		}
		if j.Status != "running" {
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("rclone core job did not join")
	return Job{}
}
func TestRcloneCoreRealCopyApprovalAuditReconcile(t *testing.T) {
	g, p, item := rcloneCoreFixture(t)
	review, e := g.PreviewRcloneCopy(context.Background(), p, rcloneRequest(g, item))
	if e != nil {
		t.Fatal(e)
	}
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "another-rclone-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteRcloneCopy(other, review.ID, "k-"+strings.Repeat("b", 32)); e == nil {
		t.Fatal("foreign session approval accepted")
	}
	key := "k-" + strings.Repeat("e", 32)
	j, e := g.ExecuteRcloneCopy(p, review.ID, key)
	if e != nil {
		t.Fatal(e)
	}
	done := awaitRclone(t, g, p, j.ID)
	if done.Status != "succeeded" || done.Rclone == nil || !done.Rclone.ResultVerified {
		t.Fatal(done)
	}
	got, name, e := g.RcloneResult(context.Background(), p, done.ID)
	if e != nil || name != item.Name || string(got) != "actual filebrowser custody to real rclone" {
		t.Fatalf("verified destination read: name=%q err=%v", name, e)
	}
	result := filepath.Join(filepath.Dir(g.path), g.rclone.guard.Directory, "resources", done.Rclone.DestinationID, item.Name)
	changed := bytes.Repeat([]byte("X"), len(got))
	if e = os.WriteFile(result, changed, 0600); e != nil {
		t.Fatal(e)
	}
	if mismatch, _, err := g.RcloneResult(context.Background(), p, done.ID); err == nil || len(mismatch) != 0 {
		t.Fatal("changed copy was served or replaced with original source bytes")
	}
	if e = os.WriteFile(result, got, 0600); e != nil {
		t.Fatal(e)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if stale, _, err := g.RcloneResult(cancelled, p, done.ID); err == nil || len(stale) != 0 {
		t.Fatal("cancelled read returned bytes")
	}
	again, e := g.ExecuteRcloneCopy(p, review.ID, key)
	if e != nil || again.ID != j.ID {
		t.Fatal(again, e)
	}
	ob, e := g.ReconcileRclone(context.Background(), p, j.ID)
	if e != nil || !ob.Matches || !ob.ObservationOnly {
		t.Fatal(ob, e)
	}
	if g.state.Schema != 23 || g.state.Rclone == nil {
		t.Fatal("missing schema-bound durable guard")
	}
	disk, e := load(g.path)
	if e != nil || disk.Rclone == nil {
		t.Fatal(e)
	}
	audit := false
	for _, a := range disk.Audit {
		if a.JobID == j.ID && a.Status == "succeeded" {
			audit = true
		}
	}
	if !audit {
		t.Fatal("core audit missing")
	}
}
func TestRcloneCoreRevocationCancelsCapturedContextAndProcess(t *testing.T) {
	g, p, item := rcloneCoreFixture(t)
	r := rcloneRequest(g, item)
	r.BytesPerSecond = 1
	review, e := g.PreviewRcloneCopy(context.Background(), p, r)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	captured := g.rclone.entries[review.ID].access.Context()
	g.mu.Unlock()
	j, e := g.ExecuteRcloneCopy(p, review.ID, "k-"+strings.Repeat("c", 32))
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	p.authority.retired = true
	g.invalidateFileAccessLocked()
	g.mu.Unlock()
	select {
	case <-captured.Done():
	default:
		t.Fatal("canonical authority publication did not synchronously cancel context")
	}
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fresh-rclone-session")
	if e != nil {
		t.Fatal(e)
	}
	done := awaitRclone(t, g, fresh, j.ID)
	if done.Status != "unknown" {
		t.Fatal(done)
	}
	if b, _, err := g.RcloneResult(context.Background(), fresh, done.ID); err == nil || len(b) != 0 {
		t.Fatal("unknown result returned download bytes")
	}
	if _, e = g.ExecuteRcloneCopy(fresh, review.ID, "k-"+strings.Repeat("d", 32)); e == nil {
		t.Fatal("unknown replayed")
	}
}

func TestRcloneCoreCompanionClaimFailureIsImmediatelyUnknown(t *testing.T) {
	g, p, item := rcloneCoreFixture(t)
	review, e := g.PreviewRcloneCopy(context.Background(), p, rcloneRequest(g, item))
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(filepath.Dir(g.path), g.rclone.guard.Directory)
	if e = os.Mkdir(filepath.Join(root, "receipts.json"), 0700); e != nil {
		t.Fatal(e)
	}
	_, e = g.ExecuteRcloneCopy(p, review.ID, "k-"+strings.Repeat("f", 32))
	if e == nil {
		t.Fatal("missing private durable claim accepted")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, j := range g.state.Jobs {
		if j.PlanID == review.ID {
			if j.Status != "unknown" {
				t.Fatalf("phantom running core job after no dispatch: %+v", j)
			}
			return
		}
	}
	t.Fatal("core claim disappeared")
}
func TestRcloneCorePendingCompanionNeverRecoversAsSuccess(t *testing.T) {
	install := rcloneInstallation(t)
	g, p, item := rcloneCoreFixture(t)
	review, e := g.PreviewRcloneCopy(context.Background(), p, rcloneRequest(g, item))
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteRcloneCopy(p, review.ID, "k-"+strings.Repeat("1", 32))
	if e != nil {
		t.Fatal(e)
	}
	done := awaitRclone(t, g, p, j.ID)
	if done.Status != "succeeded" {
		t.Fatal(done)
	}
	root := filepath.Join(filepath.Dir(g.path), g.rclone.guard.Directory)
	g.rclone.manager.Close()
	path := filepath.Join(root, "receipts.json")
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var receipts []map[string]any
	if json.Unmarshal(raw, &receipts) != nil {
		t.Fatal("private journal")
	}
	receipts[0]["status"] = "pending"
	raw, _ = json.Marshal(receipts)
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	main := g.path
	g.Close()
	reopened, e := Open(main)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if e = reopened.ConfigureRcloneComponent(context.Background(), install); e != nil {
		t.Fatal(e)
	}
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "recovery-rclone-session")
	if e != nil {
		t.Fatal(e)
	}
	recovered, e := reopened.RcloneReceipt(fresh, j.ID)
	if e != nil || recovered.Status != "unknown" {
		t.Fatalf("unreconciled dual-journal window claimed success: %+v %v", recovered, e)
	}
}

func TestRcloneCorePrivateIntentIsActorScopedInGenericState(t *testing.T) {
	g := &Gateway{}
	state := State{Jobs: []Job{{Operation: rcloneCopyOperation, Actor: "own-account", Rclone: &RcloneIntent{Source: filebrowser.Item{Name: "private-filename"}}}}}
	if got := g.scopeState(Principal{Role: "owner", Actor: "different-account"}, state); len(got.Jobs) != 0 {
		t.Fatal("private rclone intent leaked through generic owner snapshot")
	}
	if got := g.scopeState(Principal{Role: "owner", Actor: "own-account"}, state); len(got.Jobs) != 1 {
		t.Fatal("own rclone receipt hidden")
	}
}

func TestRcloneCorePrivateTerminalFailureCannotClaimSuccess(t *testing.T) {
	g, p, _ := rcloneCoreFixture(t)
	store, e := g.currentFileBrowser()
	if e != nil {
		t.Fatal(e)
	}
	a := fileGrant(t, g, p)
	item := crashPublish(t, store, a, "slow-terminal.bin", bytes.Repeat([]byte("x"), 64<<10), 78).After
	request := rcloneRequest(g, item)
	request.BytesPerSecond = 32768
	review, e := g.PreviewRcloneCopy(context.Background(), p, request)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteRcloneCopy(p, review.ID, "k-"+strings.Repeat("2", 32))
	if e != nil {
		t.Fatal(e)
	}
	journal := filepath.Join(filepath.Dir(g.path), g.rclone.guard.Directory, "receipts.json")
	if e = os.Remove(journal); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(journal, 0700); e != nil {
		t.Fatal(e)
	}
	done := awaitRclone(t, g, p, j.ID)
	if done.Status != "unknown" {
		t.Fatalf("core success escaped ambiguous private terminal save: %+v", done)
	}
}

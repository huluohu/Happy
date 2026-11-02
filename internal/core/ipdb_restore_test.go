package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func updateDB(t *testing.T, g *Gateway, name, region string) Spec {
	t.Helper()
	p, e := g.PreviewIPDatabase(owner, name, "Synthetic "+region, "Project authored", syntheticXDB(4, region))
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.Execute(owner, p.ID, NewID()); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	return p.After
}
func TestIPDBRestoreCreatesNewVersionWithoutRevertingOtherObjects(t *testing.T) {
	g := openTest(t)
	old := updateDB(t, g, "db", "old")
	updateDB(t, g, "db", "new")
	updateDB(t, g, "other", "unrelated")
	p, e := g.PreviewIPDBRestore(owner, "db", 1)
	if e != nil {
		t.Fatal(e)
	}
	if p.Operation != "ipdb.restore" || p.RestoreVersion != 1 || p.Version != 3 || p.After.Database.SHA256 != old.Database.SHA256 || p.Before.Database.Source != "Synthetic new" {
		t.Fatal(p)
	}
	before, e := g.QueryIPDatabase(owner, "db", "192.0.2.1")
	if e != nil || before.Region != "new" {
		t.Fatal(before, e)
	}
	job, e := g.Execute(owner, p.ID, "restore-key")
	if e != nil || job.Status != "succeeded" || job.Operation != "ipdb.restore" || job.RestoreVersion != 1 {
		t.Fatal(job, e)
	}
	got, e := g.QueryIPDatabase(owner, "db", "192.0.2.1")
	if e != nil || got.Region != "old" || got.Version != 4 {
		t.Fatal(got, e)
	}
	other, e := g.QueryIPDatabase(owner, "other", "192.0.2.1")
	if e != nil || other.Region != "unrelated" {
		t.Fatal(other, e)
	}
	retry, e := g.Execute(owner, p.ID, "restore-key")
	if e != nil || retry.ID != job.ID {
		t.Fatal(retry, e)
	}
	page, e := g.QueryAudit(owner, AuditQuery{Action: "ipdb.restore"})
	if e != nil || len(page.Entries) != 1 || page.Entries[0].Service != "db" {
		t.Fatal(page, e)
	}
	path := g.path
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	got, e = g.QueryIPDatabase(owner, "db", "192.0.2.1")
	if e != nil || got.Region != "old" || got.Version != 4 {
		t.Fatal(got, e)
	}
	retry, e = g.Execute(owner, p.ID, "restore-key")
	if e != nil || retry.ID != job.ID {
		t.Fatal(retry, e)
	}
}
func TestIPDBRestoreRejectsMissingCorruptHistoryAndRevokedScope(t *testing.T) {
	g := openTest(t)
	old := updateDB(t, g, "db", "old")
	updateDB(t, g, "db", "new")
	_, e := g.PreviewIPDBRestore(owner, "db", 0)
	code(t, e, "ipdb_history_missing")
	_, e = g.PreviewIPDBRestore(owner, "db", 999)
	code(t, e, "ipdb_history_missing")
	viewer := owner
	viewer.Role = "viewer"
	_, e = g.PreviewIPDBRestore(viewer, "db", 1)
	code(t, e, "forbidden")
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{"other": true}
	_, e = g.PreviewIPDBRestore(scoped, "db", 1)
	code(t, e, "forbidden")
	p, e := g.PreviewIPDBRestore(owner, "db", 1)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(scoped, p.ID, "revoked-key")
	code(t, e, "forbidden")
	blob := filepath.Join(filepath.Dir(g.path), "ipdb", old.Database.SHA256+".xdb")
	if e = os.WriteFile(blob, []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	_, e = g.PreviewIPDBRestore(owner, "db", 1)
	code(t, e, "ipdb_unavailable")
	job, e := g.Execute(owner, p.ID, "changed-blob")
	if e != nil || job.Status != "failed" {
		t.Fatal(job, e)
	}
	got, e := g.QueryIPDatabase(owner, "db", "192.0.2.1")
	if e != nil || got.Region != "new" {
		t.Fatal(got, e)
	}
}
func TestIPDBRestoreApprovalInvalidationAndIntentBoundIdempotency(t *testing.T) {
	g := openTest(t)
	updateDB(t, g, "db", "old")
	current := updateDB(t, g, "db", "new")
	p, e := g.PreviewIPDBRestore(owner, "db", 1)
	if e != nil {
		t.Fatal(e)
	}
	g.Cancel(owner, p.ID)
	_, e = g.Execute(owner, p.ID, "cancel-key")
	code(t, e, "cancelled")
	p, e = g.PreviewIPDBRestore(owner, "db", 1)
	if e != nil {
		t.Fatal(e)
	}
	g.now = func() time.Time { return p.Expires.Add(time.Second) }
	_, e = g.Execute(owner, p.ID, "expiry-key")
	code(t, e, "approval_expired")
	g.now = time.Now
	p, e = g.PreviewIPDBRestore(owner, "db", 1)
	if e != nil {
		t.Fatal(e)
	}
	updateDB(t, g, "other", "newer")
	_, e = g.Execute(owner, p.ID, "stale-key")
	code(t, e, "config_conflict")
	p, e = g.PreviewIPDBRestore(owner, "db", 1)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "restore-once"); e != nil {
		t.Fatal(e)
	}
	// Same resulting content via configure is still a different declared intent.
	p, e = g.PreviewIPDatabase(owner, "db", "Synthetic old", "Project authored", syntheticXDB(4, "old"))
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(owner, p.ID, "restore-once")
	code(t, e, "idempotency_conflict")
	_ = current
}
func TestIPDBRestoreDoesNotStealAnotherActivePriority(t *testing.T) {
	g := openTest(t)
	first := installOrderedDB(t, g, "first", 4, "old", 1)
	first.IPDBPriority = 0
	p, e := g.Preview(owner, first)
	if e != nil {
		t.Fatal(e)
	}
	g.Execute(owner, p.ID, NewID())
	installOrderedDB(t, g, "second", 4, "new", 1)
	_, e = g.PreviewIPDBRestore(owner, "first", 2)
	code(t, e, "ipdb_priority_conflict")
}
func TestIPDBRestoreUnknownSaveKeepsRecoveryFence(t *testing.T) {
	for at := 1; at <= 3; at++ {
		for _, after := range []bool{false, true} {
			g := openTest(t)
			updateDB(t, g, "db", "old")
			updateDB(t, g, "db", "new")
			p, e := g.PreviewIPDBRestore(owner, "db", 1)
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: at, after: after}
			_, e = g.Execute(owner, p.ID, "unknown-key")
			code(t, e, "outcome_unknown")
			_, e = g.QueryIPDatabase(owner, "db", "192.0.2.1")
			code(t, e, "recovery_required")
			retry, e := g.Execute(owner, p.ID, "unknown-key")
			if e != nil || retry.Status != "unknown" {
				t.Fatal(retry, e)
			}
			path := g.path
			g.Close()
			g, e = Open(path)
			if e != nil {
				t.Fatal(e)
			}
			got, e := g.QueryIPDatabase(owner, "db", "192.0.2.1")
			if e != nil {
				t.Fatal(e)
			}
			if got.Version == 2 && got.Region != "new" || got.Version == 3 && got.Region != "old" {
				t.Fatal(got)
			}
			g.Close()
		}
	}
}

func TestIPDBRestoreBaseVersionCannotDriftDuringBlobRead(t *testing.T) {
	g := openTest(t)
	old := updateDB(t, g, "db", "old")
	updateDB(t, g, "db", "new")
	db, e := g.loadIPDatabase(old)
	if e != nil {
		t.Fatal(e)
	}
	_, e = g.previewWithRestore(owner, old, db, &objectRestoreApproval{BaseVersion: 1, SnapshotVersion: 1})
	code(t, e, "config_conflict")
}
func TestIPDBRestoreDoesNotReplaceCurrentNetworkObject(t *testing.T) {
	g := openTest(t)
	updateDB(t, g, "db", "old")
	updateDB(t, g, "db", "new")
	p, e := g.Preview(owner, Spec{Kind: "tcp", Name: "db", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, NewID()); e != nil {
		t.Fatal(e)
	}
	_, e = g.PreviewIPDBRestore(owner, "db", 1)
	code(t, e, "ipdb_unavailable")
}
func TestIPDBRestorePublicReceiptKeepsOnlyKnownOperation(t *testing.T) {
	g := openTest(t)
	g.state.Jobs = append(g.state.Jobs, Job{Operation: "secret-injected-operation", RestoreVersion: 99, Code: "ipdb_storage", Status: "failed"})
	state, e := g.PublicState(owner)
	if e != nil {
		t.Fatal(e)
	}
	if state.Jobs[0].Operation != "" || state.Jobs[0].RestoreVersion != 0 || state.Jobs[0].Code != "ipdb_storage" {
		t.Fatal(state.Jobs)
	}
}

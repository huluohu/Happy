package core

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func inspectionFixture(t *testing.T, source, candidate []byte) (string, string) {
	t.Helper()
	dir := localPrivateDir(t)
	backup := filepath.Join(localPrivateDir(t), "candidate.json")
	if source != nil {
		if e := os.WriteFile(filepath.Join(dir, "state.json"), source, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(backup, candidate, 0600); e != nil {
		t.Fatal(e)
	}
	return dir, backup
}
func hasInspectionBlocker(r RecoveryInspection, code string) bool {
	for _, s := range r.Blockers {
		if s == code {
			return true
		}
	}
	return false
}
func TestRecoveryInspectionReportsLegacyWithoutMigrationOrAuthority(t *testing.T) {
	raw := []byte(`{"schema":1,"version":0,"services":[{"name":"synthetic-service","listen":"127.0.0.1:22193","target":"127.0.0.1:23193","enabled":true}],"jobs":[{"status":"running"}]}`)
	dir, backup := inspectionFixture(t, raw, []byte(`{"schema":2,"services":[]}`))
	report, e := InspectLocalRecovery(dir, backup)
	if e != nil {
		t.Fatal(e)
	}
	if report.Mode != "read-only" || report.GrantIssued || report.ApplyAvailable || report.Source.Format != "schema1" || report.Source.EnabledServices != 1 || report.Source.UnresolvedJobs != 1 || report.Candidate.Format != "schema2" {
		t.Fatal("wrong safe projection", report)
	}
	if !hasInspectionBlocker(report, "independent_authorization_required") || !hasInspectionBlocker(report, "unresolved_jobs") {
		t.Fatal("missing actual blockers", report)
	}
	after, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e != nil || !bytes.Equal(raw, after) {
		t.Fatal("inspection migrated source", e)
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 1 {
		t.Fatal("inspection created lock/token/backup/journal", e)
	}
}
func TestRecoveryInspectionNeverTrustsBackupIdentityOrLeaksPrivateMaterial(t *testing.T) {
	book := fixtureIdentity(t)
	source := diskState{State: State{Schema: 3, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Keys: map[string]string{}, Identity: &book}
	raw, e := json.Marshal(source)
	if e != nil {
		t.Fatal(e)
	}
	dir, backup := inspectionFixture(t, []byte("corrupt private source"), raw)
	if e = os.WriteFile(filepath.Join(dir, "state.json.identity-required"), []byte(identityMarker), 0600); e != nil {
		t.Fatal(e)
	}
	report, e := InspectLocalRecovery(dir, backup)
	if e != nil {
		t.Fatal(e)
	}
	if report.Source.Format != "invalid" || report.Candidate.Format != "enrolled" || !report.EnrolledFence || !hasInspectionBlocker(report, "source_identity_unverifiable") || !hasInspectionBlocker(report, "candidate_identity_not_authority") || report.ApplyAvailable || report.GrantIssued {
		t.Fatal("candidate granted recovery authority", report)
	}
	public, _ := json.Marshal(report)
	for _, secret := range []string{"fixture-owner", "Fixture owner", "argon2id", book.Epoch(), book.Accounts()[0].ID, "corrupt private source", backup, dir} {
		if strings.Contains(string(public), secret) {
			t.Fatal("inspection leaked private source")
		}
	}
}
func TestRecoveryInspectionMissingSourceWithMarkerIsNotFreshInstall(t *testing.T) {
	dir, backup := inspectionFixture(t, nil, []byte(`{"schema":1}`))
	os.WriteFile(filepath.Join(dir, "state.json.identity-required"), []byte(identityMarker), 0600)
	os.WriteFile(filepath.Join(dir, "state.json.identity-pending"), []byte("untrusted pending content"), 0600)
	report, e := InspectLocalRecovery(dir, backup)
	if e != nil {
		t.Fatal(e)
	}
	if report.Source.Format != "missing" || !report.PendingJournal || !report.EnrolledFence || !hasInspectionBlocker(report, "pending_transition") || !hasInspectionBlocker(report, "source_identity_unverifiable") || report.ApplyAvailable {
		t.Fatal("missing source became bootstrap", report)
	}
	if _, e = os.Stat(filepath.Join(dir, "access-token")); !os.IsNotExist(e) {
		t.Fatal("inspection created bootstrap credential")
	}
}
func TestRecoveryInspectionRejectsMalformedAndIdentitySmugglingInputs(t *testing.T) {
	for _, raw := range []string{`null`, `{"schema":4}`, `{"schema":2,"Schema":1}`, `{"schema":1,"schema":2}`, `{"schema":1,"unknown":"private"}`, `{"schema":2,"runtime":{"x":"\ud800"}}`, `{"schema":3,"identity":null}`, `{"schema":2,"services":[{"name":"bad","listen":"0.0.0.0:8080","target":"127.0.0.1:9090","enabled":true}]}`} {
		t.Run(raw, func(t *testing.T) {
			dir, backup := inspectionFixture(t, []byte(`{"schema":2}`), []byte(raw))
			r, e := InspectLocalRecovery(dir, backup)
			if e != nil {
				t.Fatal(e)
			}
			if r.Candidate.Format != "invalid" || !hasInspectionBlocker(r, "candidate_invalid") || r.ApplyAvailable {
				t.Fatal("unsafe candidate accepted", r)
			}
		})
	}
}
func TestRecoveryInspectionPrivatePathsDoNotFollowLinksOrCreateDirectories(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "mode", "missing-source-dir"} {
		t.Run(kind, func(t *testing.T) {
			dir, backup := inspectionFixture(t, []byte(`{"schema":2}`), []byte(`{"schema":1}`))
			switch kind {
			case "symlink":
				alias := filepath.Join(filepath.Dir(backup), "alias.json")
				os.Symlink(backup, alias)
				backup = alias
			case "hardlink":
				alias := filepath.Join(filepath.Dir(backup), "alias.json")
				os.Link(backup, alias)
				backup = alias
			case "mode":
				os.Chmod(backup, 0644)
			case "missing-source-dir":
				dir = filepath.Join(dir, "absent")
			}
			if _, e := InspectLocalRecovery(dir, backup); e == nil {
				t.Fatal("unsafe read boundary accepted", kind)
			}
			if kind == "missing-source-dir" {
				if _, e := os.Stat(dir); !os.IsNotExist(e) {
					t.Fatal("inspection created source directory")
				}
			}
		})
	}
}

func TestRecoveryInspectionRejectsSourceChangesDuringCandidateRead(t *testing.T) {
	dir, candidate := inspectionFixture(t, []byte(`{"schema":2}`), []byte(`{"schema":1}`))
	_, e := inspectLocalRecovery(dir, candidate, func(path string, limit int) ([]byte, error) {
		raw, e := readLocalPrivateInput(path, limit)
		if e == nil {
			e = os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"schema":2,"version":1}`), 0600)
		}
		return raw, e
	})
	if e == nil || e.Error() != "recovery_source_changed" {
		t.Fatal("mixed source observation accepted", e)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if string(after) != `{"schema":2,"version":1}` {
		t.Fatal("inspector reverted external change")
	}
}
func TestRecoveryInspectionAdmissionIsBoundedAndReleased(t *testing.T) {
	dir, candidate := inspectionFixture(t, []byte(`{"schema":2}`), []byte(`{"schema":1}`))
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, e := inspectLocalRecovery(dir, candidate, func(path string, limit int) ([]byte, error) {
			close(entered)
			<-release
			return readLocalPrivateInput(path, limit)
		})
		done <- e
	}()
	<-entered
	_, e := InspectLocalRecovery(dir, candidate)
	close(release)
	if e == nil || e.Error() != "recovery_inspection_busy" {
		t.Fatal("unbounded concurrent inspection", e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if _, e = InspectLocalRecovery(dir, candidate); e != nil {
		t.Fatal("inspection budget not released", e)
	}
}
func TestRecoveryInspectionNeverAcceptsLegacyBookOrOversizeCandidate(t *testing.T) {
	book := fixtureIdentity(t)
	state := diskState{State: State{Schema: 2}, Keys: map[string]string{}, Identity: &book}
	raw, _ := json.Marshal(state)
	dir, candidate := inspectionFixture(t, []byte(`{"schema":2}`), raw)
	r, e := InspectLocalRecovery(dir, candidate)
	if e != nil || r.Candidate.Format != "invalid" {
		t.Fatal("legacy Book smuggling", e)
	}
	if e = os.WriteFile(candidate, bytes.Repeat([]byte(" "), stateMaxBytes+1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectLocalRecovery(dir, candidate); e == nil {
		t.Fatal("oversize private candidate read")
	}
}

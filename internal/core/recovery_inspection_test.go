package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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
func waitRecoveryInspectionCallback(entered <-chan struct{}, done <-chan error, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-entered:
		return nil
	case err := <-done:
		return fmt.Errorf("inspection returned before callback: %v", err)
	case <-timer.C:
		return fmt.Errorf("inspection callback wait timed out")
	}
}

func recoveryInspectionReleaseOnCleanup(t *testing.T, release chan struct{}, finished <-chan struct{}) func() {
	t.Helper()
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(func() {
		unblock()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("inspection worker did not finish after release")
		}
	})
	return unblock
}

func TestRecoveryInspectionCallbackWaitAndCleanup(t *testing.T) {
	for _, normal := range []bool{false, true} {
		t.Run(fmt.Sprint(normal), func(t *testing.T) {
			entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			unblock := recoveryInspectionReleaseOnCleanup(t, release, finished)
			go func() { defer close(finished); close(entered); <-release; done <- nil }()
			if err := waitRecoveryInspectionCallback(entered, done, time.Second); err != nil {
				t.Fatal(err)
			}
			if normal {
				unblock()
				unblock()
				select {
				case <-finished:
				case <-time.After(time.Second):
					t.Fatal("controlled worker did not finish")
				}
			}
		})
	}
	for _, early := range []error{fmt.Errorf("synthetic precheck failure"), nil} {
		done := make(chan error, 1)
		done <- early
		if err := waitRecoveryInspectionCallback(make(chan struct{}), done, time.Second); err == nil || !strings.Contains(err.Error(), fmt.Sprint(early)) {
			t.Fatal("early completion must report its actual result", err)
		}
	}
	if err := waitRecoveryInspectionCallback(make(chan struct{}), make(chan error), time.Millisecond); err == nil {
		t.Fatal("missing bounded wait")
	}
}

func TestRecoveryInspectionAdmissionIsBoundedAndReleased(t *testing.T) {
	dir, candidate := inspectionFixture(t, []byte(`{"schema":2}`), []byte(`{"schema":1}`))
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	finished := make(chan struct{})
	unblock := recoveryInspectionReleaseOnCleanup(t, release, finished)
	go func() {
		defer close(finished)
		_, e := inspectLocalRecovery(dir, candidate, func(path string, limit int) ([]byte, error) {
			close(entered)
			<-release
			return readLocalPrivateInput(path, limit)
		})
		done <- e
	}()
	if err := waitRecoveryInspectionCallback(entered, done, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	_, e := InspectLocalRecovery(dir, candidate)
	unblock()
	if e == nil || e.Error() != "recovery_inspection_busy" {
		t.Fatal("unbounded concurrent inspection", e)
	}
	select {
	case e = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("inspection did not return after release")
	}
	if e != nil {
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

func TestRecoveryInspectionCurrentEnrolledSchema(t *testing.T) {
	book := fixtureIdentity(t)
	for _, schema := range []int{3, 34, 35, 36, 13, 15, 37} {
		t.Run(fmt.Sprintf("schema_%d", schema), func(t *testing.T) {
			owned := diskState{State: State{Schema: schema, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Keys: map[string]string{}, Identity: &book}
			if schema == 36 {
				// Schema36 requires its closed, empty metadata domain. This
				// is pure serialized test data; no Gateway, jobs or provider.
				owned.AutoDNS = autoFixtureDomain(t)
			}
			raw, err := json.Marshal(owned)
			if err != nil {
				t.Fatal(err)
			}
			recognized := schema == 3 || schema >= 34 && schema <= 36
			if _, err := localDecodeState(raw); (err == nil) != recognized {
				t.Fatalf("fixture decoder schema=%d accepted=%t", schema, err == nil)
			}
			dir, backup := inspectionFixture(t, raw, raw)
			path := filepath.Join(dir, "state.json")
			if err := os.WriteFile(path+".identity-required", []byte(identityMarker), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := InspectLocalRecovery(dir, backup)
			if err != nil {
				t.Fatal(err)
			}
			want := "enrolled"
			if !recognized {
				want = "invalid"
			}
			for _, projection := range []StateInspection{report.Source, report.Candidate} {
				if projection.Format != want || want == "enrolled" && projection.Schema != schema {
					t.Fatalf("safe projection schema=%d expected=%s got=%s", schema, want, projection.Format)
				}
			}
			if report.Mode != "read-only" || report.GrantIssued || report.ApplyAvailable || !hasInspectionBlocker(report, "independent_authorization_required") || !hasInspectionBlocker(report, "qualified_apply_unavailable") {
				t.Fatal("lost recovery constraints")
			}
			if want == "enrolled" && (!hasInspectionBlocker(report, "candidate_identity_not_authority") || hasInspectionBlocker(report, "source_identity_unverifiable")) {
				t.Fatal("invalid enrolled diagnostics")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, raw) {
				t.Fatal("inspection modified source")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 {
				t.Fatal("inspection created local state")
			}
			safe, err := json.Marshal(report)
			if err != nil || bytes.Contains(safe, []byte(book.Epoch())) || bytes.Contains(safe, []byte("fixture-owner")) {
				t.Fatal("private diagnostic disclosure")
			}
		})
	}
}

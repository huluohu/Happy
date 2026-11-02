package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/identity"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func localPolicy(t *testing.T) *identity.PasswordPolicy {
	t.Helper()
	p, e := identity.ParsePasswordPolicy([]byte(syntheticAccountPolicy))
	if e != nil {
		t.Fatal(e)
	}
	return p
}

const localSyntheticPassword = "isolated local enrollment fixture secret"

func TestLocalInitializeRequiresExactUnexpiredOneUseReviewAndAllowsLogin(t *testing.T) {
	path := filepath.Join(localPrivateDir(t), "state.json")
	c, e := OpenLocalIdentity(path, localPolicy(t))
	if e != nil {
		t.Fatal(e)
	}
	p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Synthetic owner"}, localSyntheticPassword)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(p)
	if bytes.Contains(raw, []byte(localSyntheticPassword)) || bytes.Contains(raw, []byte("argon2")) || p.IdentityVersion != 0 || p.After.Role != "owner" || p.After.ID == "" {
		t.Fatal("invalid or sensitive review")
	}
	if _, e = c.Execute(p.ID+"wrong", true); e == nil {
		t.Fatal("wrong review executed")
	}
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("preview wrote identity", e)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, e := c.Execute(p.ID, true); e == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("review was not single use", wins.Load())
	}
	c.Close()
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	principal, e := g.AuthenticateIdentity("isolated-owner", localSyntheticPassword, "isolated-new-login")
	if e != nil || principal.Actor != p.After.ID || principal.Role != "owner" {
		t.Fatal("new enrolled login failed", e)
	}
	if e = g.CheckPrincipal(owner); e == nil {
		t.Fatal("bootstrap authority survived initialization")
	}
}

func TestLocalRecoveryCannotBypassCurrentAccountAuthentication(t *testing.T) {
	path := filepath.Join(localPrivateDir(t), "state.json")
	book := fixtureIdentity(t)
	s := diskState{State: State{Schema: 3, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Identity: &book, Keys: map[string]string{}}
	if e := save(path, s); e != nil {
		t.Fatal(e)
	}
	if e := writeIdentityMarker(path); e != nil {
		t.Fatal(e)
	}
	c, e := OpenLocalIdentity(path, localPolicy(t))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.Preview(LocalIdentityDraft{Operation: "recover", Username: "fixture-owner"}, localSyntheticPassword); e == nil || e.Error() != "local_recovery_authorization_required" {
		t.Fatal("custody allowed password reset", e)
	}
	c.Close()
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if _, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "original-owner-login"); e != nil {
		t.Fatal("refusal destroyed existing credential", e)
	}
	if _, e = g.AuthenticateIdentity("fixture-owner", localSyntheticPassword, "unqualified-reset-login"); e == nil {
		t.Fatal("unqualified replacement credential accepted")
	}
}

func TestLocalReviewExpiryCancelAndChangedSourceCannotWrite(t *testing.T) {
	for _, kind := range []string{"expiry", "cancel", "source", "directory"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(localPrivateDir(t), "state.json")
			c, e := OpenLocalIdentity(path, localPolicy(t))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Isolated owner"}, localSyntheticPassword)
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "expiry":
				c.g.now = func() time.Time { return p.Expires }
			case "cancel":
				if e = c.Cancel(p.ID); e != nil {
					t.Fatal(e)
				}
				if _, e = c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "another-owner", DisplayName: "Another fixture"}, localSyntheticPassword); e == nil {
					t.Fatal("cancelled custody proof admitted another plan")
				}
			case "source":
				os.WriteFile(path, []byte(localEmptyState), 0600)
			case "directory":
				os.Chmod(filepath.Dir(path), 0755)
			}
			if _, e = c.Execute(p.ID, true); e == nil {
				t.Fatal("stale custody/confirmation executed")
			}
			if _, e = os.Stat(path + ".identity-required"); !os.IsNotExist(e) {
				t.Fatal("failed proof wrote marker", e)
			}
		})
	}
}

func TestLocalInterruptedTransitionRemainsFencedWithoutIndependentRecoveryProof(t *testing.T) {
	for _, stage := range []string{"journal", "journal.after-rename", "journal.before-directory-sync", "marker.created", "marker.before-file-sync", "marker.before-rename", "marker.after-rename", "marker.before-directory-sync", "marker", "state.created", "state.before-file-sync", "state.before-rename", "state.after-rename", "state.before-directory-sync", "state", "cleanup.before-remove", "cleanup.before-directory-sync", "cleanup"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(localPrivateDir(t), "state.json")
			c, e := OpenLocalIdentity(path, localPolicy(t))
			if e != nil {
				t.Fatal(e)
			}
			p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Isolated owner"}, localSyntheticPassword)
			if e != nil {
				t.Fatal(e)
			}
			c.fault = func(at string) error {
				if at == stage {
					return errors.New("synthetic interrupted IO")
				}
				return nil
			}
			if _, e = c.Execute(p.ID, true); e == nil || e.Error() != "outcome_unknown" {
				t.Fatal("fault did not fence", e)
			}
			c.Close()
			if stage == "cleanup" || stage == "cleanup.before-directory-sync" {
				g, e := Open(path)
				if e != nil {
					t.Fatal("committed cleanup not readable", e)
				}
				g.Close()
				return
			}
			if g, e := Open(path); e == nil {
				g.Close()
				t.Fatal("pending transition started service")
			}
			journalBefore, e := os.ReadFile(path + ".identity-pending")
			if e != nil {
				t.Fatal(e)
			}
			resume, e := OpenLocalIdentity(path, nil)
			if e != nil {
				t.Fatal(e)
			}
			before := localFixtureBytes(t, filepath.Dir(path))
			if _, e = resume.Preview(LocalIdentityDraft{Operation: "resume"}, ""); e == nil || e.Error() != "local_recovery_authorization_required" {
				t.Fatal("unsafe resume accepted", e)
			}
			if _, e = resume.Preview(LocalIdentityDraft{Operation: "initialize", Username: "another-owner", DisplayName: "Another owner"}, localSyntheticPassword); e == nil {
				t.Fatal("pending became fresh initialization")
			}
			if _, e = resume.Execute(p.ID, true); e == nil {
				t.Fatal("old approval replayed")
			}
			resume.Close()
			assertLocalFixtureUnchanged(t, filepath.Dir(path), before)
			after, e := os.ReadFile(path + ".identity-pending")
			if e != nil || !bytes.Equal(journalBefore, after) {
				t.Fatal("refusal lost journal", e)
			}
		})
	}
}

func TestLocalResumeRejectsCorruptionSourceMismatchAndCapacityWithoutReplacingJournal(t *testing.T) {
	for _, kind := range []string{"corruption", "source-mismatch", "capacity"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(localPrivateDir(t), "state.json")
			c, e := OpenLocalIdentity(path, localPolicy(t))
			if e != nil {
				t.Fatal(e)
			}
			p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Isolated owner"}, localSyntheticPassword)
			if e != nil {
				t.Fatal(e)
			}
			c.fault = func(at string) error {
				if at == "journal" {
					return errors.New("synthetic interrupted IO")
				}
				return nil
			}
			c.Execute(p.ID, true)
			c.Close()
			journalPath := path + ".identity-pending"
			raw, e := os.ReadFile(journalPath)
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "corruption":
				raw = bytes.Replace(raw, []byte("isolated-owner"), []byte("corrupt--owner"), 1)
				os.WriteFile(journalPath, raw, 0600)
			case "source-mismatch":
				os.WriteFile(path, []byte(localEmptyState), 0600)
			case "capacity":
				j, e := parseLocalJournal(raw)
				if e != nil {
					t.Fatal(e)
				}
				s, e := localDecodeState(j.Candidate)
				if e != nil {
					t.Fatal(e)
				}
				last := s.Jobs[len(s.Jobs)-1]
				s.Jobs = make([]Job, 10000)
				s.Jobs[len(s.Jobs)-1] = last
				j.Candidate, e = json.Marshal(s)
				if e != nil {
					t.Fatal(e)
				}
				raw, e = encodeLocalJournal(j)
				if e != nil {
					t.Fatal(e)
				}
				os.WriteFile(journalPath, raw, 0600)
			}
			r, e := OpenLocalIdentity(path, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			if _, e = r.Preview(LocalIdentityDraft{Operation: "resume"}, ""); e == nil {
				t.Fatal("unsafe resume retained an approval", kind)
			}
			after, e := os.ReadFile(journalPath)
			if e != nil || !bytes.Equal(raw, after) {
				t.Fatal("failed resume replaced predecessor", e)
			}
		})
	}
}

func TestLocalRepeatedRejectedResumePreservesExactPrivateEvidence(t *testing.T) {
	path := filepath.Join(localPrivateDir(t), "state.json")
	c, e := OpenLocalIdentity(path, localPolicy(t))
	if e != nil {
		t.Fatal(e)
	}
	p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Isolated owner"}, localSyntheticPassword)
	if e != nil {
		t.Fatal(e)
	}
	c.fault = func(at string) error {
		if at == "state" {
			return errors.New("synthetic interruption")
		}
		return nil
	}
	if _, e = c.Execute(p.ID, true); e == nil {
		t.Fatal("fixture did not interrupt")
	}
	c.Close()
	before := localFixtureBytes(t, filepath.Dir(path))
	for i := 0; i < 3; i++ {
		r, e := OpenLocalIdentity(path, nil)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = r.Preview(LocalIdentityDraft{Operation: "resume"}, ""); e == nil || e.Error() != "local_recovery_authorization_required" {
			t.Fatal("repeated custody authorized resume", e)
		}
		r.Close()
		assertLocalFixtureUnchanged(t, filepath.Dir(path), before)
	}
}

func TestStartupCredentialPreflightRejectsBeforeStateRewriteOrListenerRestore(t *testing.T) {
	path := filepath.Join(localPrivateDir(t), "state.json")
	s := diskState{State: State{Schema: 2, Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Keys: map[string]string{}}
	svc := spec(t)
	svc.Enabled = true
	s.Services = append(s.Services, svc)
	if e := save(path, s); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(path)
	g, e := OpenWithOptions(path, OpenOptions{StartupCheck: func(mode string) error {
		if mode != "bootstrap-token" {
			t.Fatal("wrong mode")
		}
		return errors.New("synthetic credential preflight rejection")
	}})
	if e == nil {
		g.Close()
		t.Fatal("credential preflight ignored")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected startup rewrote state")
	}
	l, e := net.Listen("tcp4", svc.Listen)
	if e != nil {
		t.Fatal("rejected startup restored listener", e)
	}
	l.Close()
}

func TestLocalUnpublishedJournalFailureCreatesNoIdentityAndCannotReplayProof(t *testing.T) {
	for _, stage := range []string{"before-journal", "journal.created", "journal.before-file-sync", "journal.before-rename"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(localPrivateDir(t), "state.json")
			c, e := OpenLocalIdentity(path, localPolicy(t))
			if e != nil {
				t.Fatal(e)
			}
			p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Isolated owner"}, localSyntheticPassword)
			if e != nil {
				t.Fatal(e)
			}
			c.fault = func(at string) error {
				if at == stage {
					return errors.New("synthetic unpublished write failure")
				}
				return nil
			}
			if _, e = c.Execute(p.ID, true); e == nil || e.Error() != "outcome_unknown" {
				t.Fatal("failure not fenced", e)
			}
			if _, e = c.Execute(p.ID, true); e == nil {
				t.Fatal("consumed grant replayed")
			}
			c.Close()
			for _, name := range []string{path, path + ".identity-pending", path + ".identity-required"} {
				if _, e = os.Stat(name); !os.IsNotExist(e) {
					t.Fatal("unpublished failure created named identity state", e)
				}
			}
			g, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			if g.AuthenticationMode() != "bootstrap-token" {
				t.Fatal("failed initialization enrolled")
			}
			g.Close()
		})
	}
}

func TestLocalForgedCanonicalJournalCannotAuthorizeIdentityCandidate(t *testing.T) {
	path := filepath.Join(localPrivateDir(t), "state.json")
	c, e := OpenLocalIdentity(path, localPolicy(t))
	if e != nil {
		t.Fatal(e)
	}
	p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Isolated owner"}, localSyntheticPassword)
	if e != nil {
		t.Fatal(e)
	}
	c.fault = func(at string) error {
		if at == "journal" {
			return errors.New("synthetic interruption")
		}
		return nil
	}
	if _, e = c.Execute(p.ID, true); e == nil {
		t.Fatal("fixture did not interrupt")
	}
	c.Close()
	raw, e := os.ReadFile(path + ".identity-pending")
	if e != nil {
		t.Fatal(e)
	}
	j, e := parseLocalJournal(raw)
	if e != nil {
		t.Fatal(e)
	}
	j.Plan.Actor = "local-custody:forged"
	candidate, e := localDecodeState(j.Candidate)
	if e != nil {
		t.Fatal(e)
	}
	candidate.Jobs[len(candidate.Jobs)-1].Actor = j.Plan.Actor
	candidate.Audit[len(candidate.Audit)-1].Actor = j.Plan.Actor
	j.Candidate, e = json.Marshal(candidate)
	if e != nil {
		t.Fatal(e)
	}
	forged, e := encodeLocalJournal(j)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = parseLocalJournal(forged); e != nil {
		t.Fatal("fixture not canonically checksum-valid", e)
	}
	if e = os.WriteFile(path+".identity-pending", forged, 0600); e != nil {
		t.Fatal(e)
	}
	before := localFixtureBytes(t, filepath.Dir(path))
	r, e := OpenLocalIdentity(path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if _, e = r.Preview(LocalIdentityDraft{Operation: "resume"}, ""); e == nil || e.Error() != "local_recovery_authorization_required" {
		t.Fatal("canonical checksum acted as authentication", e)
	}
	assertLocalFixtureUnchanged(t, filepath.Dir(path), before)
}

func TestLocalInitializeRejectsLegacyOrUnresolvedMigrationBeforeAnyWrite(t *testing.T) {
	for _, kind := range []string{"valid", "schema1", "running", "unknown", "write-blocked"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(localPrivateDir(t), "state.json")
			s, e := localDecodeState([]byte(localEmptyState))
			if e != nil {
				t.Fatal(e)
			}
			expected := "local_initialize_unavailable"
			switch kind {
			case "schema1":
				s.Schema = 1
			case "running", "unknown":
				s.Jobs = append(s.Jobs, Job{ID: "legacy-job", Actor: "legacy-actor", Status: kind})
				expected = "local_initialize_unresolved_jobs"
			case "write-blocked":
				s.WriteBlocked = true
			}
			if e = save(path, s); e != nil {
				t.Fatal(e)
			}
			before, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			c, e := OpenLocalIdentity(path, localPolicy(t))
			if e != nil {
				t.Fatal(e)
			}
			p, e := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "isolated-owner", DisplayName: "Isolated owner"}, localSyntheticPassword)
			if kind == "valid" {
				if e != nil {
					t.Fatal("positive admission control failed", e)
				}
				c.Cancel(p.ID)
			} else if e == nil || e.Error() != expected {
				t.Fatal("unsafe migration admitted or wrong rejection", kind, e)
			}
			c.Close()
			after, e := os.ReadFile(path)
			if e != nil || !bytes.Equal(before, after) {
				t.Fatal("migration preview changed source", e)
			}
			for _, suffix := range []string{".identity-pending", ".identity-required", ".v1.backup"} {
				if _, e = os.Stat(path + suffix); !os.IsNotExist(e) {
					t.Fatal("offline preview wrote migration/identity material", e)
				}
			}
		})
	}
}

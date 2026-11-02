package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSignerJournalRecoveredMetadataContractExists(t *testing.T) {
	if !reflect.ValueOf(openTest(t)).MethodByName("InspectRecoveredSignerReference").IsValid() {
		t.Fatal("missing authenticated synthetic journal recovery metadata contract")
	}
}

// Synthetic signing material exists only in test memory or an anonymous child
// pipe. The trusted verifier is passed independently, never read from the log.
type journalFixtureAuthority struct{ private ed25519.PrivateKey }

func (a journalFixtureAuthority) SealJournal(raw []byte) ([]byte, error) {
	body := append([]byte("happy:synthetic-reference-journal:v1\x00"), raw...)
	return append(ed25519.Sign(a.private, body), raw...), nil
}
func (a journalFixtureAuthority) OpenJournal(raw []byte) ([]byte, error) {
	if len(raw) < 64 {
		return nil, errors.New("PRIVATE-AUTH-ERROR")
	}
	body := append([]byte("happy:synthetic-reference-journal:v1\x00"), raw[64:]...)
	if !ed25519.Verify(a.private.Public().(ed25519.PublicKey), body, raw[:64]) {
		return nil, errors.New("PRIVATE-AUTH-ERROR")
	}
	return bytes.Clone(raw[64:]), nil
}
func journalAuthority(t *testing.T) journalFixtureAuthority {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("synthetic journal custody unavailable on this platform; not runtime-qualified")
	}
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return journalFixtureAuthority{key}
}
func journalDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return dir
}
func journalRecordFixture() signerJournalRecord {
	return signerJournalRecord{ID: "synthetic-transaction", Digest: stringsRepeatHash(), Actor: "synthetic-owner", Epoch: "synthetic-identity-epoch", Listen: "127.0.0.1:18601", Certificate: "synthetic-cert", Fingerprint: stringsRepeatHash(), Version: 7, At: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), Expires: time.Date(2026, 11, 1, 0, 2, 0, 0, time.UTC), State: "unknown"}
}
func stringsRepeatHash() string {
	return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
func TestSignerJournalAuthenticatedAtomicRoundtripAndRecoveryOnly(t *testing.T) {
	dir := journalDirectory(t)
	a := journalAuthority(t)
	j, e := openReferenceJournal(dir, "synthetic-store", a, true)
	if e != nil {
		t.Fatal("fresh journal", e)
	}
	r := journalRecordFixture()
	if e = j.begin(r); e != nil {
		t.Fatal(e)
	}
	if e = j.finish(r.ID, r.Digest, "confirmed"); e != nil {
		t.Fatal(e)
	}
	if _, e = openReferenceJournal(dir, "synthetic-store", a, false); e == nil {
		t.Fatal("second process/writer admitted")
	}
	info, e := os.Stat(filepath.Join(dir, signerJournalName))
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private journal mode", e)
	}
	j.Close()
	j, e = openReferenceJournal(dir, "synthetic-store", a, false)
	if e != nil {
		t.Fatal("reopen", e)
	}
	defer j.Close()
	recovered, e := j.record(r.ID, r.Digest)
	if e != nil || recovered.State != "confirmed" || !j.readOnly {
		t.Fatal("historical record", recovered, e)
	}
	r.ID = "new-transaction"
	if e = j.begin(r); e == nil {
		t.Fatal("reopen became publish authority")
	}
}

type journalFixtureBackend struct {
	*referenceFixture
	namespace string
}

func (s *journalFixtureBackend) ReferenceJournalNamespace() string { return s.namespace }
func (s *journalFixtureBackend) LookupRecoveredReference(ctx context.Context, r signerJournalRecord) (signerReferenceDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookups++
	if s.lookupMode == "error" {
		return signerReferenceDecision{}, errors.New("PRIVATE-RECOVERY-LOOKUP")
	}
	if old, ok := s.records[r.ID]; ok {
		if old.Digest != r.Digest || old.Listen != r.Listen || old.Binding.Actor != r.Actor || old.Binding.IdentityEpoch != r.Epoch || old.Binding.Certificate != r.Certificate || old.Binding.CertificateSHA256 != r.Fingerprint || old.Binding.Version != r.Version {
			return signerReferenceDecision{}, errors.New("PRIVATE-FOREIGN-HISTORY")
		}
		return signerReferenceDecision{r.ID, r.Digest, "confirmed"}, nil
	}
	return signerReferenceDecision{r.ID, r.Digest, "not_applied"}, nil
}
func journalGateway(t *testing.T) (*Gateway, Principal, SignerStageDraft, *journalFixtureBackend, journalFixtureAuthority) {
	return prepareJournalGateway(t, true)
}
func prepareJournalGateway(t *testing.T, attach bool) (*Gateway, Principal, SignerStageDraft, *journalFixtureBackend, journalFixtureAuthority) {
	t.Helper()
	g, d, source, _ := referenceSetup(t)
	if e := os.Chmod(filepath.Dir(g.path), 0700); e != nil {
		t.Fatal(e)
	}
	if e := g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "journal-original-session")
	if e != nil {
		t.Fatal(e)
	}
	source.actor = p.Actor
	backend := &journalFixtureBackend{source, "synthetic-journal-store"}
	g.signerPairSource = backend
	state, e := g.Snapshot(p)
	if e != nil {
		t.Fatal(e)
	}
	d.Version = state.Version
	a := journalAuthority(t)
	if attach {
		if e = g.attachSignerReferenceJournal(a, backend.namespace, true); e != nil {
			t.Fatal("attach", e)
		}
	}
	return g, p, d, backend, a
}
func TestSignerJournalRestartReconcilesWithoutTransferringApproval(t *testing.T) {
	g, p, d, backend, a := journalGateway(t)
	v := referenceStage(t, g, p, d)
	referenceApprove(t, g, p, v)
	backend.mode = "lost"
	r, e := g.CommitSignerReference(context.Background(), p, v.ID, "PRIVATE-OLD-IDEMPOTENCY-KEY")
	if e != nil || r.State != "unknown" {
		t.Fatal(r, e)
	}
	path := g.path
	g.Close()
	restored, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if restored.signerPairSource != nil {
		t.Fatal("production provider restored")
	}
	restored.signerPairSource = backend
	if e = restored.attachSignerReferenceJournal(a, backend.namespace, false); e != nil {
		t.Fatal(e)
	}
	current, e := restored.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "new-journal-session")
	if e != nil {
		t.Fatal(e)
	}
	signs, writes := backend.signs, backend.writes
	if _, e = restored.CommitSignerReference(context.Background(), current, v.ID, "PRIVATE-OLD-IDEMPOTENCY-KEY"); e == nil {
		t.Fatal("recovered record became approval")
	}
	if _, e = restored.ApproveSignerReference(current, v.ID); e == nil {
		t.Fatal("recovered record reapproved")
	}
	if _, e = restored.StageSignerReference(context.Background(), current, d); e == nil {
		t.Fatal("reopened journal allowed publication")
	}
	if _, e = restored.InspectRecoveredSignerReference(context.Background(), p, v.ID, v.Digest); e == nil {
		t.Fatal("old session recovered authority")
	}
	recovered, e := restored.InspectRecoveredSignerReference(context.Background(), current, v.ID, v.Digest)
	if e != nil || recovered.State != "confirmed" || recovered.ActivationAvailable || recovered.Mode != "synthetic-recovery" || backend.writes != writes || backend.signs != signs {
		t.Fatal("recovered metadata", recovered, e)
	}
	raw, e := os.ReadFile(filepath.Join(filepath.Dir(path), signerJournalName))
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{p.Session, "PRIVATE-OLD-IDEMPOTENCY-KEY", backend.ref.ID} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("secret persisted in journal")
		}
	}
}
func TestSignerJournalDurableIntentRequiredBeforeDispatch(t *testing.T) {
	g, p, d, backend, _ := journalGateway(t)
	v := referenceStage(t, g, p, d)
	referenceApprove(t, g, p, v)
	g.signerReferenceJournal.fault = func(phase string) error {
		if phase == "before-rename" {
			return errors.New("PRIVATE-FSYNC-FAILURE")
		}
		return nil
	}
	r, e := g.CommitSignerReference(context.Background(), p, v.ID, "no-dispatch")
	if e == nil || backend.writes != 0 || r.State == "confirmed" || strings.Contains(e.Error(), "PRIVATE") {
		t.Fatal("undurable intent dispatched", r, e, backend.writes)
	}
	if _, e = g.StageSignerReference(context.Background(), p, d); e == nil {
		t.Fatal("journal error fell back to RAM")
	}
}

type faultyJournalAuthority struct {
	base journalFixtureAuthority
	mode string
}

func (a *faultyJournalAuthority) SealJournal(raw []byte) ([]byte, error) {
	switch a.mode {
	case "plain":
		return bytes.Clone(raw), nil
	case "panic":
		panic("PRIVATE-SEAL-PANIC")
	case "error":
		return nil, errors.New("PRIVATE-SEAL-ERROR")
	}
	return a.base.SealJournal(raw)
}
func (a *faultyJournalAuthority) OpenJournal(raw []byte) ([]byte, error) {
	return a.base.OpenJournal(raw)
}
func TestSignerJournalSealerCannotWriteUnverifiableIntent(t *testing.T) {
	dir := journalDirectory(t)
	a := &faultyJournalAuthority{base: journalAuthority(t)}
	j, e := openReferenceJournal(dir, "synthetic-store", a, true)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	before, e := os.ReadFile(filepath.Join(dir, signerJournalName))
	if e != nil {
		t.Fatal(e)
	}
	a.mode = "plain"
	if e = j.begin(journalRecordFixture()); e == nil {
		t.Fatal("unverifiable envelope treated as durable intent")
	}
	after, e := os.ReadFile(filepath.Join(dir, signerJournalName))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("unverified bytes replaced evidence", e)
	}
}
func TestSignerJournalTamperNamespaceCanonicalAndPermissionsFailClosed(t *testing.T) {
	for _, mode := range []string{"tamper", "missing", "empty", "oversize", "mode", "symlink", "hardlink", "wrong-authority", "namespace", "duplicate", "unknown-field", "rollback", "fresh-existing"} {
		t.Run(mode, func(t *testing.T) {
			dir := journalDirectory(t)
			a := journalAuthority(t)
			j, e := openReferenceJournal(dir, "synthetic-store", a, true)
			if e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, signerJournalName)
			original, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if e = j.begin(journalRecordFixture()); e != nil {
				t.Fatal(e)
			}
			j.Close()
			auth := a
			namespace := "synthetic-store"
			fresh := false
			switch mode {
			case "tamper":
				raw, _ := os.ReadFile(path)
				raw[len(raw)-1] ^= 1
				os.WriteFile(path, raw, 0600)
			case "missing":
				os.Remove(path)
			case "empty":
				os.WriteFile(path, nil, 0600)
			case "oversize":
				os.WriteFile(path, make([]byte, signerJournalLimit+1), 0600)
			case "mode":
				os.Chmod(path, 0644)
			case "symlink":
				other := filepath.Join(dir, "unrelated")
				os.Rename(path, other)
				os.Symlink(other, path)
			case "hardlink":
				os.Link(path, filepath.Join(dir, "another-link"))
			case "wrong-authority":
				auth = journalAuthority(t)
			case "namespace":
				namespace = "foreign-store"
			case "duplicate", "unknown-field":
				payload, _ := a.OpenJournal(original)
				if mode == "duplicate" {
					payload = bytes.Replace(payload, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1)
				} else {
					payload = append(append(payload[:len(payload)-1], []byte(`,"extra":true`)...), '}')
				}
				raw, _ := a.SealJournal(payload)
				os.WriteFile(path, raw, 0600)
			case "rollback":
				os.WriteFile(path, original, 0600)
			case "fresh-existing":
				fresh = true
			}
			reopened, e := openReferenceJournal(dir, namespace, auth, fresh)
			if mode == "rollback" {
				// No independent continuity anchor: valid old signed history can hide an
				// entry, but must never become publication authority or evidence of absence.
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				if !reopened.readOnly {
					t.Fatal("rollback enabled writes")
				}
				r := journalRecordFixture()
				if _, e = reopened.record(r.ID, r.Digest); e == nil {
					t.Fatal("missing history invented")
				}
				if e = reopened.begin(r); e == nil {
					t.Fatal("rollback allowed replay")
				}
			} else if e == nil {
				reopened.Close()
				t.Fatal("invalid journal accepted", mode)
			}
		})
	}
}
func TestSignerJournalAtomicFaultsPreserveOldOrNewWholeSnapshot(t *testing.T) {
	for _, phase := range []string{"before-temp", "after-write", "before-file-sync", "after-file-sync", "after-close", "before-rename", "after-rename", "before-directory-sync", "after-directory-sync"} {
		t.Run(phase, func(t *testing.T) {
			dir := journalDirectory(t)
			a := journalAuthority(t)
			j, e := openReferenceJournal(dir, "synthetic-store", a, true)
			if e != nil {
				t.Fatal(e)
			}
			j.fault = func(current string) error {
				if current == phase {
					return errors.New("PRIVATE-FS-FAULT")
				}
				return nil
			}
			if e = j.begin(journalRecordFixture()); e == nil || !j.fenced {
				t.Fatal("fault not fenced", e)
			}
			j.Close()
			reopened, e := openReferenceJournal(dir, "synthetic-store", a, false)
			if e != nil {
				t.Fatal("torn snapshot", phase, e)
			}
			defer reopened.Close()
			record, e := reopened.record(journalRecordFixture().ID, journalRecordFixture().Digest)
			afterRename := phase == "after-rename" || phase == "before-directory-sync" || phase == "after-directory-sync"
			if afterRename && (e != nil || record.State != "unknown") {
				t.Fatal("renamed intent lost", record, e)
			}
			if !afterRename && e == nil {
				t.Fatal("unrenamed intent appeared")
			}
		})
	}
}

func TestSignerJournalPublishAndFinishFaultBoundaries(t *testing.T) {
	phases := []string{"before-temp", "after-write", "before-file-sync", "after-file-sync", "after-close", "before-rename", "after-rename", "before-directory-sync", "after-directory-sync"}
	for _, saveNumber := range []int{1, 2} {
		for _, phase := range phases {
			t.Run(fmt.Sprintf("save%d/%s", saveNumber, phase), func(t *testing.T) {
				g, p, d, backend, a := journalGateway(t)
				v := referenceStage(t, g, p, d)
				referenceApprove(t, g, p, v)
				saves := 0
				g.signerReferenceJournal.fault = func(current string) error {
					if current == "before-temp" {
						saves++
					}
					if saves == saveNumber && current == phase {
						return errors.New("PRIVATE-STORAGE-ERROR")
					}
					return nil
				}
				r, e := g.CommitSignerReference(context.Background(), p, v.ID, "storage-fault-attempt")
				if e == nil || strings.Contains(e.Error(), "PRIVATE") {
					t.Fatal("storage failure hidden/leaked", r, e)
				}
				want := saveNumber - 1
				if backend.writes != want || r.State == "confirmed" {
					t.Fatal("durability/dispatch failure", r, backend.writes, want)
				}
				if saveNumber == 2 && r.State != "unknown" {
					t.Fatal("published outcome claimed stable", r)
				}
				if _, e = g.CommitSignerReference(context.Background(), p, v.ID, "storage-fault-attempt"); e == nil {
					t.Fatal("fenced transaction fell back to RAM")
				}
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				reopened.signerPairSource = backend
				if e = reopened.attachSignerReferenceJournal(a, backend.namespace, false); e != nil {
					t.Fatal("atomic snapshot corrupted", e)
				}
				current, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "fault-restarted-owner")
				if e != nil {
					t.Fatal(e)
				}
				historical, e := reopened.InspectRecoveredSignerReference(context.Background(), current, v.ID, v.Digest)
				hasIntent := saveNumber == 2 || phase == "after-rename" || phase == "before-directory-sync" || phase == "after-directory-sync"
				if hasIntent {
					expected := "not_applied"
					if saveNumber == 2 {
						expected = "confirmed"
					}
					if e != nil || historical.State != expected || historical.ActivationAvailable {
						t.Fatal("fault reconciliation", historical, e)
					}
				} else if e == nil {
					t.Fatal("missing intent became absence proof", historical)
				}
				if backend.writes != want {
					t.Fatal("recovery replayed dispatch")
				}
			})
		}
	}
}
func TestSignerJournalExpiryOrCancellationDuringIntentCannotDispatch(t *testing.T) {
	for _, mode := range []string{"context", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			g, p, d, backend, _ := journalGateway(t)
			v := referenceStage(t, g, p, d)
			referenceApprove(t, g, p, v)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fired := false
			g.signerReferenceJournal.fault = func(phase string) error {
				if phase == "after-directory-sync" && !fired {
					fired = true
					if mode == "context" {
						cancel()
					} else {
						expired := v.Expires
						g.now = func() time.Time { return expired }
					}
				}
				return nil
			}
			r, e := g.CommitSignerReference(ctx, p, v.ID, "expired-intent")
			if e == nil || r.State != "not_applied" || backend.writes != 0 {
				t.Fatal("stale post-intent dispatch", mode, r, e)
			}
			record, e := g.signerReferenceJournal.record(v.ID, v.Digest)
			if e != nil || record.State != "not_applied" {
				t.Fatal("known predispatch result lost", record, e)
			}
		})
	}
}
func TestSignerJournalConcurrentUpdatesAndInProcessRollbackFence(t *testing.T) {
	dir := journalDirectory(t)
	a := journalAuthority(t)
	j, e := openReferenceJournal(dir, "synthetic-store", a, true)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	old, _ := os.ReadFile(filepath.Join(dir, signerJournalName))
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			r := journalRecordFixture()
			r.ID = fmt.Sprintf("transaction-%02d", index)
			if e := j.begin(r); e != nil {
				t.Error(e)
			}
			if e := j.finish(r.ID, r.Digest, "confirmed"); e != nil {
				t.Error(e)
			}
		}(i)
	}
	wg.Wait()
	if len(j.payload.Records) != 24 || j.payload.Revision != 49 {
		t.Fatal("concurrent journal updates lost")
	}
	if e = os.WriteFile(filepath.Join(dir, signerJournalName), old, 0600); e != nil {
		t.Fatal(e)
	}
	if e = j.check(); e == nil || !j.fenced {
		t.Fatal("in-process authenticated rollback ignored")
	}
}
func TestSignerJournalFailedAttachCannotFallBackToMemory(t *testing.T) {
	g, p, d, backend, a := prepareJournalGateway(t, false)
	if e := os.WriteFile(filepath.Join(filepath.Dir(g.path), signerJournalName), []byte("corrupt synthetic log"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := g.attachSignerReferenceJournal(a, backend.namespace, false); e == nil {
		t.Fatal("corrupt journal attached")
	}
	if _, e := g.StageSignerReference(context.Background(), p, d); e == nil || backend.writes != 0 {
		t.Fatal("corrupt journal fell back to RAM", e)
	}
}

type gatedJournalFixture struct {
	*journalFixtureBackend
	entered, release chan struct{}
}

func (s *gatedJournalFixture) LookupRecoveredReference(ctx context.Context, r signerJournalRecord) (signerReferenceDecision, error) {
	s.entered <- struct{}{}
	select {
	case <-s.release:
	case <-ctx.Done():
		return signerReferenceDecision{}, ctx.Err()
	}
	return s.journalFixtureBackend.LookupRecoveredReference(ctx, r)
}
func TestSignerJournalRecoveredQueryRechecksRevokedSession(t *testing.T) {
	g, p, d, backend, a := journalGateway(t)
	v := referenceStage(t, g, p, d)
	referenceApprove(t, g, p, v)
	backend.mode = "lost"
	if _, e := g.CommitSignerReference(context.Background(), p, v.ID, "before-revocation"); e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	gated := &gatedJournalFixture{backend, make(chan struct{}, 1), make(chan struct{})}
	reopened.signerPairSource = gated
	if e = reopened.attachSignerReferenceJournal(a, backend.namespace, false); e != nil {
		t.Fatal(e)
	}
	controller, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "recovery-controller")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(controller); e != nil {
		t.Fatal(e)
	}
	actor, selected := issuedFixture(t, reopened, "recovery-selected-session")
	approval, e := reopened.PreviewSelectiveSessions(controller, SessionRevokeDraft{TargetID: actor.Actor, Mode: "one", SessionID: selected.ID}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		receipt, e := reopened.InspectRecoveredSignerReference(context.Background(), actor, v.ID, v.Digest)
		if receipt.ID != "" {
			done <- errors.New("revoked session received recovered metadata")
			return
		}
		done <- e
	}()
	awaitPairSignal(t, gated.entered)
	if _, e = reopened.ExecuteAccountChange(controller, approval.ID, "revoke-recovery-reader"); e != nil {
		t.Fatal(e)
	}
	close(gated.release)
	select {
	case e = <-done:
		code(t, e, "unauthorized")
	case <-time.After(3 * time.Second):
		t.Fatal("recovered lookup stalled")
	}
	if backend.writes != 1 {
		t.Fatal("query changed publication")
	}
}

type aliasingJournalAuthority struct{ base journalFixtureAuthority }

func (a aliasingJournalAuthority) SealJournal(raw []byte) ([]byte, error) {
	return a.base.SealJournal(raw)
}
func (a aliasingJournalAuthority) OpenJournal(raw []byte) ([]byte, error) {
	if _, e := a.base.OpenJournal(raw); e != nil {
		return nil, e
	}
	return raw[64:], nil
}
func TestSignerJournalVerifierAliasingCannotCorruptDurableIntent(t *testing.T) {
	dir := journalDirectory(t)
	base := journalAuthority(t)
	a := aliasingJournalAuthority{base}
	j, e := openReferenceJournal(dir, "synthetic-store", a, true)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	raw, e := os.ReadFile(filepath.Join(dir, signerJournalName))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = base.OpenJournal(raw); e != nil {
		t.Fatal("verifier alias corrupted signed genesis", e)
	}
	r := journalRecordFixture()
	if e = j.begin(r); e != nil {
		t.Fatal(e)
	}
	j.Close()
	reopened, e := openReferenceJournal(dir, "synthetic-store", a, false)
	if e != nil {
		t.Fatal("verifier alias corrupted intent", e)
	}
	defer reopened.Close()
	if _, e = reopened.record(r.ID, r.Digest); e != nil {
		t.Fatal(e)
	}
}
func TestSignerJournalDispatchRechecksSessionAfterIntentSync(t *testing.T) {
	g, p, d, backend, _ := journalGateway(t)
	expires := g.now().Add(30 * time.Second)
	p.authority.expires = expires
	v := referenceStage(t, g, p, d)
	referenceApprove(t, g, p, v)
	fired := false
	g.signerReferenceJournal.fault = func(phase string) error {
		if phase == "after-directory-sync" && !fired {
			fired = true
			g.now = func() time.Time { return expires }
		}
		return nil
	}
	receipt, e := g.CommitSignerReference(context.Background(), p, v.ID, "session-expired-at-dispatch")
	if e == nil || e.Error() != "unauthorized" || backend.writes != 0 || receipt.ID != "" {
		t.Fatal("expired session dispatched/received metadata", receipt, e, backend.writes)
	}
}
func TestSignerJournalInFlightStageCannotCrossRecoveryOnlyAttach(t *testing.T) {
	g, p, d, backend, a := prepareJournalGateway(t, false)
	j, e := openReferenceJournal(filepath.Dir(g.path), backend.namespace, a, true)
	if e != nil {
		t.Fatal(e)
	}
	j.Close()
	backend.acquireEntered = make(chan struct{}, 1)
	backend.acquireRelease = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		view, e := g.StageSignerReference(context.Background(), p, d)
		if view.ID != "" {
			done <- errors.New("stage inserted after recovery-only attach")
			return
		}
		done <- e
	}()
	awaitPairSignal(t, backend.acquireEntered)
	if e = g.attachSignerReferenceJournal(a, backend.namespace, false); e != nil {
		t.Fatal(e)
	}
	close(backend.acquireRelease)
	select {
	case e = <-done:
		if e == nil {
			t.Fatal("stage crossed readonly attach")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stage stalled")
	}
	if len(g.signerReferenceStages) != 0 {
		t.Fatal("recovery-only ledger contains new stage")
	}
}

type markedJournalAuthority struct {
	base          journalFixtureAuthority
	privateMarker string
}

func (a markedJournalAuthority) SealJournal(raw []byte) ([]byte, error) {
	return a.base.SealJournal(raw)
}
func (a markedJournalAuthority) OpenJournal(raw []byte) ([]byte, error) {
	return a.base.OpenJournal(raw)
}
func TestSignerJournalOpaqueDiagnosticsProtectAuthorityAtValueAndPointer(t *testing.T) {
	a := markedJournalAuthority{journalAuthority(t), "PRIVATE-JOURNAL-AUTH-SENTINEL"}
	j, e := openReferenceJournal(journalDirectory(t), "synthetic-store", a, true)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	for _, value := range []any{j, *j} {
		rendered := fmt.Sprintf("%+v %#v", value, value)
		if strings.Contains(rendered, a.privateMarker) {
			t.Fatal("opaque journal value exposed authenticator internals")
		}
		raw, e := json.Marshal(value)
		if e != nil || strings.Contains(string(raw), a.privateMarker) {
			t.Fatal("journal diagnostics JSON exposed authenticator")
		}
	}
}

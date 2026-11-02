package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// Child provider history is nonsecret authenticated metadata, separate from the
// journal it is used to check. This is a synthetic atomic source, not a vault.
type syntheticSourceHistory struct {
	Namespace string
	Records   []signerJournalRecord
}
type durableJournalFixture struct {
	*journalFixtureBackend
	directory string
	authority journalFixtureAuthority
	crash     string
	now       time.Time
}

func killSyntheticChild() {
	self, e := os.FindProcess(os.Getpid())
	if e != nil {
		os.Exit(93)
	}
	if self.Kill() != nil {
		os.Exit(94)
	}
	select {}
}
func (s *durableJournalFixture) PublishReference(ctx context.Context, p signerReferencePublication) (signerReferenceDecision, error) {
	d, e := s.journalFixtureBackend.PublishReference(ctx, p)
	if e != nil || d.State != "confirmed" {
		return d, e
	}
	s.mu.Lock()
	records := make([]signerJournalRecord, 0, len(s.records))
	for _, pub := range s.records {
		records = append(records, signerJournalRecord{ID: pub.ID, Digest: pub.Digest, Actor: pub.Binding.Actor, Epoch: pub.Binding.IdentityEpoch, Listen: pub.Listen, Certificate: pub.Binding.Certificate, Fingerprint: pub.Binding.CertificateSHA256, Version: pub.Binding.Version, At: s.now, Expires: s.now.Add(2 * time.Minute), State: "confirmed"})
	}
	s.mu.Unlock()
	sort.Slice(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	raw, e := json.Marshal(syntheticSourceHistory{s.namespace, records})
	if e != nil {
		return signerReferenceDecision{}, e
	}
	sealed, e := s.authority.SealJournal(raw)
	if e != nil {
		return signerReferenceDecision{}, e
	}
	f, e := os.CreateTemp(s.directory, ".synthetic-source-")
	if e != nil {
		return signerReferenceDecision{}, e
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if _, e = f.Write(sealed); e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = f.Close()
	}
	if e == nil {
		e = os.Rename(name, filepath.Join(s.directory, "synthetic-source-history.json"))
	}
	if e != nil {
		return signerReferenceDecision{}, e
	}
	dir, e := os.Open(s.directory)
	if e != nil {
		return signerReferenceDecision{}, e
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return signerReferenceDecision{}, e
	}
	if s.crash == "after-provider" {
		killSyntheticChild()
	}
	return d, nil
}
func (s *durableJournalFixture) history() (syntheticSourceHistory, error) {
	raw, e := os.ReadFile(filepath.Join(s.directory, "synthetic-source-history.json"))
	if os.IsNotExist(e) {
		return syntheticSourceHistory{Namespace: s.namespace, Records: []signerJournalRecord{}}, nil
	}
	if e != nil || len(raw) > signerJournalLimit {
		return syntheticSourceHistory{}, errors.New("synthetic history unavailable")
	}
	payload, e := s.authority.OpenJournal(raw)
	if e != nil {
		return syntheticSourceHistory{}, e
	}
	var history syntheticSourceHistory
	if json.Unmarshal(payload, &history) != nil || history.Namespace != s.namespace || history.Records == nil {
		return syntheticSourceHistory{}, errors.New("synthetic history invalid")
	}
	return history, nil
}
func (s *durableJournalFixture) LookupRecoveredReference(ctx context.Context, r signerJournalRecord) (signerReferenceDecision, error) {
	history, e := s.history()
	if e != nil {
		return signerReferenceDecision{}, e
	}
	for _, old := range history.Records {
		if old.ID != r.ID {
			continue
		}
		if old.Digest != r.Digest || old.Actor != r.Actor || old.Epoch != r.Epoch || old.Listen != r.Listen || old.Certificate != r.Certificate || old.Fingerprint != r.Fingerprint || old.Version != r.Version {
			return signerReferenceDecision{}, errors.New("synthetic history conflict")
		}
		return signerReferenceDecision{r.ID, r.Digest, "confirmed"}, nil
	}
	return signerReferenceDecision{r.ID, r.Digest, "not_applied"}, nil
}

type syntheticCrashInput struct {
	Directory, Point, Namespace                       string
	JournalSeed, SignerSeed                           []byte
	Certificate, Fingerprint, Hostname, Listen, RefID string
	Version                                           uint64
	Now                                               time.Time
}

// Never called by a product binary. Secrets are synthetic and supplied only on
// an anonymous pipe, not argv/env/disk; stdout is public review metadata only.
func TestSignerJournalCrashChild(t *testing.T) {
	if os.Getenv("HAPPY_SYNTHETIC_SIGNER_JOURNAL_CHILD") != "1" {
		return
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	if e != nil || len(raw) > 8192 {
		t.Fatal("fixture input unavailable")
	}
	var in syntheticCrashInput
	if json.Unmarshal(raw, &in) != nil || len(in.JournalSeed) != 32 || len(in.SignerSeed) != 32 {
		t.Fatal("fixture input invalid")
	}
	clear(raw)
	marker, e := os.ReadFile(filepath.Join(in.Directory, ".happy-synthetic-journal-test"))
	if e != nil || string(marker) != "happy-synthetic-journal-test-v1\n" {
		t.Fatal("not owned synthetic root")
	}
	g, e := Open(filepath.Join(in.Directory, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	g.now = func() time.Time { return in.Now }
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-crash-session")
	if e != nil {
		t.Fatal(e)
	}
	a := journalFixtureAuthority{ed25519.NewKeyFromSeed(in.JournalSeed)}
	clear(in.JournalSeed)
	source := &pairFixtureSource{signer: ed25519.NewKeyFromSeed(in.SignerSeed), ref: SignerReference{ID: in.RefID, Revision: 1, Provider: "synthetic-v1"}, generation: 1, actor: p.Actor, object: in.Certificate}
	clear(in.SignerSeed)
	backend := &durableJournalFixture{journalFixtureBackend: &journalFixtureBackend{referenceFixture: &referenceFixture{pairFixtureSource: source, heads: map[string]uint64{}, records: map[string]signerReferencePublication{}}, namespace: in.Namespace}, directory: in.Directory, authority: a, crash: in.Point, now: in.Now}
	g.signerPairSource = backend
	if e = g.attachSignerReferenceJournal(a, in.Namespace, true); e != nil {
		t.Fatal(e)
	}
	d := SignerStageDraft{Certificate: in.Certificate, Fingerprint: in.Fingerprint, Hostname: in.Hostname, Listen: in.Listen, Version: in.Version, Reference: source.ref}
	v := referenceStage(t, g, p, d)
	referenceApprove(t, g, p, v)
	if e = json.NewEncoder(os.Stdout).Encode(v); e != nil {
		t.Fatal(e)
	}
	saves := 0
	g.signerReferenceJournal.fault = func(phase string) error {
		if phase == "before-temp" {
			saves++
		}
		if saves == 1 && ((in.Point == "before-intent" && phase == "before-temp") || (in.Point == "intent-file-synced" && phase == "after-file-sync") || (in.Point == "intent-renamed" && phase == "after-rename") || (in.Point == "after-intent" && phase == "after-directory-sync")) {
			killSyntheticChild()
		}
		if saves == 2 && ((in.Point == "before-terminal" && phase == "before-rename") || (in.Point == "after-terminal" && phase == "after-directory-sync")) {
			killSyntheticChild()
		}
		return nil
	}
	if _, e = g.CommitSignerReference(context.Background(), p, v.ID, "synthetic-crash-idempotency"); e != nil {
		t.Fatal(e)
	}
	t.Fatal("expected abrupt fixture death did not occur")
}
func TestSignerJournalRealProcessCrashWindowsAndRestartReconciliation(t *testing.T) {
	for _, point := range []string{"before-intent", "intent-file-synced", "intent-renamed", "after-intent", "after-provider", "before-terminal", "after-terminal"} {
		t.Run(point, func(t *testing.T) {
			g, p, d, backend, a := prepareJournalGateway(t, false)
			directory := filepath.Dir(g.path)
			now := g.now()
			if e := os.WriteFile(filepath.Join(directory, ".happy-synthetic-journal-test"), []byte("happy-synthetic-journal-test-v1\n"), 0600); e != nil {
				t.Fatal(e)
			}
			input := syntheticCrashInput{Directory: directory, Point: point, Namespace: backend.namespace, JournalSeed: a.private.Seed(), SignerSeed: backend.signer.(ed25519.PrivateKey).Seed(), Certificate: d.Certificate, Fingerprint: d.Fingerprint, Hostname: d.Hostname, Listen: d.Listen, RefID: backend.ref.ID, Version: d.Version, Now: now}
			encoded, e := json.Marshal(input)
			if e != nil {
				t.Fatal(e)
			}
			g.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSignerJournalCrashChild$")
			cmd.Env = append(os.Environ(), "HAPPY_SYNTHETIC_SIGNER_JOURNAL_CHILD=1")
			cmd.Stdin = bytes.NewReader(encoded)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			e = cmd.Run()
			clear(encoded)
			if ctx.Err() != nil || e == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != -1 {
				t.Fatalf("expected isolated process death, got error=%v status=%v stderr=%s", e, cmd.ProcessState, stderr.String())
			}
			var view SignerStageView
			if json.Unmarshal(stdout.Bytes(), &view) != nil || view.ID == "" {
				t.Fatal("missing public child review", stdout.String())
			}
			restored, e := Open(filepath.Join(directory, "state.json"))
			if e != nil {
				t.Fatal("OS lock not released / state damaged", e)
			}
			defer restored.Close()
			recoveredSource := &durableJournalFixture{journalFixtureBackend: backend, directory: directory, authority: a, now: now}
			restored.signerPairSource = recoveredSource
			if e = restored.attachSignerReferenceJournal(a, backend.namespace, false); e != nil {
				t.Fatal("reopen crash history", e)
			}
			current, e := restored.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "synthetic-restarted-session")
			if e != nil {
				t.Fatal(e)
			}
			history, e := recoveredSource.history()
			if e != nil {
				t.Fatal(e)
			}
			published := point == "after-provider" || point == "before-terminal" || point == "after-terminal"
			want := 0
			if published {
				want = 1
			}
			if len(history.Records) != want {
				t.Fatal("wrong source dispatch count", point, len(history.Records))
			}
			receipt, e := restored.InspectRecoveredSignerReference(context.Background(), current, view.ID, view.Digest)
			hasIntent := point != "before-intent" && point != "intent-file-synced"
			if !hasIntent {
				if e == nil {
					t.Fatal("uncommitted/orphan intent accepted", receipt)
				}
			} else {
				expected := "not_applied"
				if published {
					expected = "confirmed"
				}
				if e != nil || receipt.State != expected || receipt.ActivationAvailable {
					t.Fatal("crash reconciliation", point, receipt, e)
				}
			}
			if _, e = restored.CommitSignerReference(context.Background(), current, view.ID, "synthetic-crash-idempotency"); e == nil {
				t.Fatal("crash record reused as approval")
			}
			if _, e = restored.StageSignerReference(context.Background(), current, d); e == nil {
				t.Fatal("crash recovery enabled new publish")
			}
			if _, e = restored.InspectRecoveredSignerReference(context.Background(), p, view.ID, view.Digest); e == nil {
				t.Fatal("precrash session restored")
			}
			after, e := recoveredSource.history()
			if e != nil || len(after.Records) != want {
				t.Fatal("metadata query replayed publish", e)
			}
		})
	}
}

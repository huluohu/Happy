package core

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const signerJournalName = "signer-reference-journal.json"
const signerJournalLimit = 256 << 10

// Independent trusted authenticator; no concrete production provider exists.
// Callbacks are bounded, must not reenter Gateway/journal, and do not authorize
// operations. A checksum or a verifier supplied by the input is insufficient.
// Returned buffers are fresh caller-owned copies; journal clears them best-effort.
type signerJournalAuthority interface {
	SealJournal([]byte) ([]byte, error)
	OpenJournal([]byte) ([]byte, error)
}
type signerJournalRecord struct {
	ID          string    `json:"id"`
	Digest      string    `json:"digest"`
	Actor       string    `json:"actor"`
	Epoch       string    `json:"epoch"`
	Listen      string    `json:"listen"`
	Certificate string    `json:"certificate"`
	Fingerprint string    `json:"fingerprint"`
	Version     uint64    `json:"version"`
	At          time.Time `json:"at"`
	Expires     time.Time `json:"expires"`
	State       string    `json:"state"`
}

func (signerJournalRecord) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[reference journal metadata]")
}

type signerJournalPayload struct {
	Schema    int                   `json:"schema"`
	Namespace string                `json:"namespace"`
	Revision  uint64                `json:"revision"`
	Records   []signerJournalRecord `json:"records"`
}

// Indirection keeps value diagnostics opaque without copying the mutex.
type signerReferenceJournal struct{ *signerReferenceJournalData }
type signerReferenceJournalData struct {
	mu                       sync.Mutex
	root                     *os.Root
	lock                     *os.File
	directory                string
	info                     os.FileInfo
	authority                signerJournalAuthority
	payload                  signerJournalPayload
	last                     [32]byte
	readOnly, fenced, closed bool
	fault                    func(string) error
}

func (signerReferenceJournal) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[authenticated reference journal]")
}
func (signerReferenceJournal) MarshalJSON() ([]byte, error) {
	return []byte(`"[authenticated reference journal]"`), nil
}

// Lookup must return definitive immutable history; a transient404, pruned receipt
// or pending remote operation is UNKNOWN, never proof of nonpublication.
type signerReferenceRecoveryBackend interface {
	signerReferenceBackend
	ReferenceJournalNamespace() string
	LookupRecoveredReference(context.Context, signerJournalRecord) (signerReferenceDecision, error)
}

func referenceBackendNamespace(b signerReferenceRecoveryBackend) (name string, err error) {
	defer func() {
		if recover() != nil {
			name = ""
			err = journalError()
		}
	}()
	name = b.ReferenceJournalNamespace()
	if !signerReferenceName.MatchString(name) {
		return "", journalError()
	}
	return name, nil
}

// Private test integration only. No caller can attach through OpenOptions or a
// product transport. Existing authenticated state custody and volume are reused.
func (g *Gateway) attachSignerReferenceJournal(a signerJournalAuthority, namespace string, fresh bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.signerReferenceBlocked || g.signerReferenceJournal != nil || len(g.signerReferenceStages) != 0 {
		return journalError()
	}
	g.signerReferenceBlocked = true
	b, ok := g.signerPairSource.(signerReferenceRecoveryBackend)
	if !ok || g.state.Identity == nil {
		return journalError()
	}
	expected, e := referenceBackendNamespace(b)
	if e != nil || expected != namespace {
		return journalError()
	}
	j, e := openReferenceJournal(filepath.Dir(g.path), namespace, a, fresh)
	if e != nil {
		return journalError()
	}
	g.signerReferenceJournal = j
	g.signerReferenceBlocked = false
	return nil
}
func (g *Gateway) referenceJournalGuardLocked(write bool) error {
	if g.signerReferenceBlocked {
		return journalError()
	}
	if j := g.signerReferenceJournal; j != nil {
		if e := j.check(); e != nil {
			g.signerReferenceBlocked = true
			return journalError()
		}
		if write && j.readOnly {
			return fail("reference_recovery_readonly")
		}
	}
	return nil
}
func (g *Gateway) referenceJournalBeginLocked(s *signerReferenceStage) error {
	if j := g.signerReferenceJournal; j != nil {
		p := s.publication
		r := signerJournalRecord{ID: p.ID, Digest: p.Digest, Actor: p.Binding.Actor, Epoch: p.Binding.IdentityEpoch, Listen: p.Listen, Certificate: p.Binding.Certificate, Fingerprint: p.Binding.CertificateSHA256, Version: p.Binding.Version, At: g.now().UTC(), Expires: s.view.Expires.UTC(), State: "unknown"}
		if e := j.begin(r); e != nil {
			g.signerReferenceBlocked = true
			return journalError()
		}
	}
	return nil
}
func (g *Gateway) referenceJournalFinishLocked(s *signerReferenceStage) error {
	if j := g.signerReferenceJournal; j != nil {
		if e := j.finish(s.view.ID, s.view.Digest, s.view.State); e != nil {
			g.signerReferenceBlocked = true
			s.view.State = "unknown"
			return fail("outcome_unknown")
		}
	}
	return nil
}
func recoveredReferenceDecision(ctx context.Context, b signerReferenceRecoveryBackend, r signerJournalRecord) (state string) {
	state = "unknown"
	defer func() {
		if recover() != nil {
			state = "unknown"
		}
	}()
	d, e := b.LookupRecoveredReference(ctx, r)
	if e == nil && d.ID == r.ID && d.Digest == r.Digest && (d.State == "confirmed" || d.State == "not_applied") {
		return d.State
	}
	return state
}

// Historical metadata only: current enrolled owner must independently log in.
// Neither old session, key, opaque reference nor approval is reconstructed.
func (g *Gateway) InspectRecoveredSignerReference(ctx context.Context, p Principal, id, digest string) (SignerReferenceReceipt, error) {
	g.mu.Lock()
	if e := g.referenceOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	if g.state.Identity == nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("identity_uninitialized")
	}
	if e := g.referenceJournalGuardLocked(false); e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	j := g.signerReferenceJournal
	if j == nil || !j.readOnly {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, journalError()
	}
	r, e := j.record(id, digest)
	if e != nil || r.Actor != p.Actor || r.Epoch != p.IdentityEpoch {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("reference_unavailable")
	}
	b, ok := g.signerPairSource.(signerReferenceRecoveryBackend)
	if !ok {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, fail("signer_unavailable")
	}
	ctx, release, e := g.enterReference(ctx)
	if e != nil {
		g.mu.Unlock()
		return SignerReferenceReceipt{}, e
	}
	defer release()
	g.mu.Unlock()
	state := recoveredReferenceDecision(ctx, b, r)
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.referenceOwnerLocked(p); e != nil {
		return SignerReferenceReceipt{}, e
	}
	if e = g.referenceJournalGuardLocked(false); e != nil {
		return SignerReferenceReceipt{}, e
	}
	current, e := j.record(id, digest)
	if e != nil {
		return SignerReferenceReceipt{}, e
	}
	receipt := SignerReferenceReceipt{ID: id, Digest: digest, State: state, Mode: "synthetic-recovery"}
	if current.State != "unknown" && state != "unknown" && current.State != state {
		receipt.State = "unknown"
		return receipt, fail("reference_evidence_conflict")
	}
	if state != "unknown" {
		if e = j.finish(id, digest, state); e != nil {
			g.signerReferenceBlocked = true
			receipt.State = "unknown"
			return receipt, fail("outcome_unknown")
		}
	}
	return receipt, nil
}

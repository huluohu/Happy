// Package recoveryauth validates private independent-factor intents. It cannot
// apply recovery. Production has no configured provider in this implementation.
package recoveryauth

import (
	"errors"
	"fmt"
	"io"
)

const independent = "independent-Happy-factor"
const domain = "Happy/IndependentRecoveryProof/v1\x00"

var errDenied = errors.New("recovery_proof_rejected")
var errUnavailable = errors.New("recovery_provider_unavailable")
var errUnknown = errors.New("recovery_outcome_unknown")
var errNotApplied = errors.New("provider_known_not_applied")

// Binding is private preflight input. JSON serialization is reserved for the
// private signing wire; it must never be logged or returned as a safe status.
type Binding struct {
	Deployment, Subject, Target, Operation       string
	TrustVersion, ConfigVersion, IdentityVersion uint64
	SourceHash, CandidateHash, ManifestHash      string
}

func (Binding) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[private recovery binding]") }

type Status struct {
	Mode             string
	Phase            string
	ApplyAvailable   bool
	WriteGrantIssued bool
}

func status(phase string) Status { return Status{Mode: "validation-only", Phase: phase} }

// Challenge contains private transfer bytes. Explicit Bytes access is required;
// ordinary formatting/JSON must not expose the binding, nonce or proof material.
type Challenge struct{ private *challengeData }
type challengeData struct{ raw []byte }

func (c Challenge) Bytes() []byte {
	if c.private == nil {
		return nil
	}
	return append([]byte(nil), c.private.raw...)
}
func (Challenge) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private recovery challenge]")
}
func (Challenge) MarshalJSON() ([]byte, error) { return []byte(`"[private recovery challenge]"`), nil }

type payload struct {
	Version int     `json:"version"`
	Purpose string  `json:"purpose"`
	Issuer  string  `json:"issuer"`
	Epoch   string  `json:"epoch"`
	KeyID   string  `json:"keyID"`
	Nonce   string  `json:"nonce"`
	Created int64   `json:"created"`
	Expires int64   `json:"expires"`
	Binding Binding `json:"binding"`
}
type proof struct {
	Challenge payload `json:"challenge"`
	Signature string  `json:"signature"`
}
type recordKey struct{ deployment, subject string }
type registration struct {
	keyID     string
	publicKey [32]byte
	kind      string
	active    bool
	version   uint64
}
type attempt struct {
	payload  payload
	deadline int64
	phase    string
}
type state struct {
	issuer, epoch string
	wall, ticks   int64 // provider-owned seconds; ticks nondecreasing within epoch
	records       map[recordKey]registration
	attempts      map[string]attempt
}

// Implementations must isolate trusted registration/ledger state, serialize the
// whole callback and commit atomically. Snapshot returns a detached read-only
// copy. Restart changes epoch but preserves pending ledger entries. No production
// implementation or externally configurable provider exists in this stage.
type provider interface {
	snapshot() (state, error)
	update(func(*state) error) error
}
type Authority struct {
	p       provider
	entropy io.Reader
}

func NewUnavailable() *Authority              { return &Authority{} }
func (*Authority) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[recovery authority]") }

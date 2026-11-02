package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"
)

// This private journal is integrity checked inside the proven OS custody
// boundary. Its checksum detects corruption, not a malicious same-UID owner.
type localJournalPayload struct {
	Schema     int               `json:"schema"`
	SourceHash string            `json:"sourceHash"`
	Candidate  json.RawMessage   `json:"candidate"`
	Plan       LocalIdentityPlan `json:"plan"`
}
type localJournalEnvelope struct {
	Payload  localJournalPayload `json:"payload"`
	Checksum string              `json:"checksum"`
}

func encodeLocalJournal(p localJournalPayload) ([]byte, error) {
	raw, e := json.Marshal(p)
	if e != nil {
		return nil, fail("local_journal_invalid")
	}
	defer clear(raw)
	sum := sha256.Sum256(raw)
	result, e := json.Marshal(localJournalEnvelope{Payload: p, Checksum: hex.EncodeToString(sum[:])})
	if e != nil || len(result) > stateMaxBytes+8192 {
		clear(result)
		return nil, fail("storage_limit")
	}
	return result, nil
}
func parseLocalJournal(raw []byte) (localJournalPayload, error) {
	bad := func() (localJournalPayload, error) { return localJournalPayload{}, fail("local_journal_invalid") }
	if len(raw) == 0 || len(raw) > stateMaxBytes+8192 || !utf8.Valid(raw) {
		return bad()
	}
	var env localJournalEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return bad()
	}
	canonical, e := encodeLocalJournal(env.Payload)
	if e != nil {
		return bad()
	}
	defer clear(canonical)
	if !bytes.Equal(raw, canonical) {
		return bad()
	}
	p := env.Payload
	hash, e := hex.DecodeString(p.SourceHash)
	if e != nil || len(hash) != 32 || p.Schema != 1 || !localIdentityOperation(p.Plan.Operation) || p.Plan.ID == "" || p.Plan.After.ID == "" || p.Plan.Digest == "" {
		return bad()
	}
	s, e := localDecodeState(p.Candidate)
	if e != nil || (s.Schema != 3 && s.Schema != 4 && s.Schema != 5 && s.Schema != 6 && s.Schema != 7 && s.Schema != 8 && s.Schema != 9 && s.Schema != 10 && s.Schema != 11 && s.Schema != 12) || s.Identity == nil || s.WriteBlocked {
		return bad()
	}
	for _, svc := range s.Services {
		if svc.Enabled {
			return bad()
		}
	}
	if len(s.Jobs) == 0 || len(s.Audit) == 0 {
		return bad()
	}
	j := s.Jobs[len(s.Jobs)-1]
	a := s.Audit[len(s.Audit)-1]
	if j.PlanID != p.Plan.ID || j.Operation != p.Plan.Operation || j.Actor != p.Plan.Actor || j.Digest != p.Plan.Digest || j.Status != "succeeded" || a.JobID != j.ID || a.Action != j.Operation || a.Actor != j.Actor || a.Digest != j.Digest || a.Status != "succeeded" {
		return bad()
	}
	matched := false
	for _, account := range s.Identity.Accounts() {
		if account.ID == p.Plan.After.ID {
			actual, _ := json.Marshal(account)
			expected, _ := json.Marshal(p.Plan.After)
			matched = bytes.Equal(actual, expected)
		}
	}
	if !matched {
		return bad()
	}
	return p, nil
}
func (c *LocalIdentity) checkpoint(stage string) error {
	if c.fault != nil {
		return c.fault(stage)
	}
	return nil
}
func (c *LocalIdentity) ensureMarker() error {
	raw, e := localRead(c.root, "state.json.identity-required", 128)
	if e != nil {
		return e
	}
	defer clear(raw)
	if raw != nil {
		if string(raw) != identityMarker {
			return fail("identity_recovery_required")
		}
		return c.syncDirectory()
	}
	// Publish only complete marker bytes. A crash must leave either no marker
	// or the exact permanent marker, never a named empty/partial file that
	// would make an otherwise valid journal impossible to resume.
	return c.atomicWrite("state.json.identity-required", []byte(identityMarker))
}
func (c *LocalIdentity) commit(next diskState, p LocalIdentityPlan) error {
	raw, e := json.Marshal(next)
	if e != nil {
		return e
	}
	defer clear(raw)
	// Every resume first replaces the old journal with a capacity-checked
	// successor bound to the actual current state. Candidate-match completion
	// retains the exact identity/verifier and adds only its distinct receipt.
	journal, e := encodeLocalJournal(localJournalPayload{Schema: 1, SourceHash: hex.EncodeToString(c.sourceHash[:]), Candidate: raw, Plan: p})
	if e != nil {
		return e
	}
	defer clear(journal)
	if e = c.checkpoint("before-journal"); e != nil {
		return e
	}
	if e = c.atomicWrite(localJournalName, journal); e != nil {
		return e
	}
	if e = c.checkpoint("journal"); e != nil {
		return e
	}
	if e = c.ensureMarker(); e != nil {
		return e
	}
	if e = c.checkpoint("marker"); e != nil {
		return e
	}
	if e = c.atomicWrite("state.json", raw); e != nil {
		return e
	}
	if e = c.checkpoint("state"); e != nil {
		return e
	}
	if e = c.checkpoint("cleanup.before-remove"); e != nil {
		return e
	}
	if e = c.root.Remove(localJournalName); e != nil {
		return e
	}
	if e = c.checkpoint("cleanup.before-directory-sync"); e != nil {
		return e
	}
	if e = c.syncDirectory(); e != nil {
		return e
	}
	return c.checkpoint("cleanup")
}

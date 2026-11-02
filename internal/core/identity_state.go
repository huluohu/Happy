package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"io"
	"os"
	"path/filepath"
)

// Private disk encoding only. State and ConfigSnapshot deliberately have no
// identity field; all public projections must keep using those public types.
type plainDiskState diskState
type privateDiskEnvelope struct {
	plainDiskState
	IdentityData json.RawMessage `json:"identity,omitempty"`
}

func (s diskState) MarshalJSON() ([]byte, error) {
	v := privateDiskEnvelope{plainDiskState: plainDiskState(s)}
	if s.Identity != nil {
		raw, e := s.Identity.MarshalPrivate()
		if e != nil {
			return nil, e
		}
		v.IdentityData = raw
	}
	return json.Marshal(v)
}
func (s *diskState) UnmarshalJSON(raw []byte) error {
	if e := validateDiskEnvelope(raw); e != nil {
		return e
	}
	var value privateDiskEnvelope
	if e := json.Unmarshal(raw, &value); e != nil {
		return e
	}
	*s = diskState(value.plainDiskState)
	if len(value.IdentityData) > 0 && !bytes.Equal(bytes.TrimSpace(value.IdentityData), []byte("null")) {
		book, e := identity.ParseBook(value.IdentityData)
		if e != nil {
			return fail("identity_recovery_required")
		}
		s.Identity = &book
	}
	return nil
}

// Legacy schema1/2 files may omit default fields; all keys still have exact
// spelling and may occur only once. Enrolled schema3 always has every field.
func validateDiskEnvelope(raw []byte) error {
	allowed := map[string]bool{"writeBlocked": true, "snapshots": true, "schema": true, "version": true, "appliedVersion": true, "services": true, "jobs": true, "audit": true, "runtime": true, "idempotencyKeys": true, "identity": true}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return fail("invalid_state")
	}
	seen := map[string]json.RawMessage{}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return fail("invalid_state")
		}
		key, ok := token.(string)
		if !ok || (!allowed[key] && key != "tlsListeners") {
			return fail("invalid_state")
		}
		if _, ok := seen[key]; ok {
			return fail("invalid_state")
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return fail("invalid_state")
		}
		seen[key] = value
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') {
		return fail("invalid_state")
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return fail("invalid_state")
	}
	var schema int
	if json.Unmarshal(seen["schema"], &schema) != nil {
		return fail("invalid_state")
	}
	if _, exists := seen["tlsListeners"]; exists && schema != 4 && schema != 5 && schema != 6 && schema != 7 && schema != 8 && schema != 9 && schema != 10 && schema != 11 && schema != 12 {
		return fail("invalid_state")
	}
	if schema == 4 || schema == 5 || schema == 6 || schema == 7 || schema == 8 || schema == 9 || schema == 10 || schema == 11 || schema == 12 {
		if value, exists := seen["tlsListeners"]; exists && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail("invalid_state")
		}
	}
	if schema == 3 || schema == 4 || schema == 5 || schema == 6 || schema == 7 || schema == 8 || schema == 9 || schema == 10 || schema == 11 || schema == 12 {
		for key := range allowed {
			value, ok := seen[key]
			if !ok || (key != "runtime" && bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
				return fail("identity_recovery_required")
			}
		}
	}
	return nil
}

const identityMarker = "happy-identity-required-v1\n"

func validateIdentityStorage(path string, s diskState) error {
	marker := path + ".identity-required"
	info, e := os.Lstat(marker)
	if os.IsNotExist(e) {
		if s.Identity != nil || s.Schema == 3 || s.Schema == 4 || s.Schema == 5 || s.Schema == 6 || s.Schema == 7 || s.Schema == 8 || s.Schema == 9 || s.Schema == 10 || s.Schema == 11 || s.Schema == 12 {
			return fail("identity_recovery_required")
		}
		return nil
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() != int64(len(identityMarker)) {
		return fail("identity_recovery_required")
	}
	f, e := os.Open(marker)
	if e != nil {
		return fail("identity_recovery_required")
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, int64(len(identityMarker)+1)))
	if e != nil || string(raw) != identityMarker || s.Identity == nil || (s.Schema != 3 && s.Schema != 4 && s.Schema != 5 && s.Schema != 6 && s.Schema != 7 && s.Schema != 8 && s.Schema != 9 && s.Schema != 10 && s.Schema != 11 && s.Schema != 12) {
		return fail("identity_recovery_required")
	}
	if _, e = s.Identity.MarshalPrivate(); e != nil {
		return fail("identity_recovery_required")
	}
	return nil
}
func writeIdentityMarker(path string) error {
	f, e := os.OpenFile(path+".identity-required", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return fail("identity_recovery_required")
	}
	if _, e = f.WriteString(identityMarker); e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return fail("outcome_unknown")
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return fail("outcome_unknown")
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		return fail("outcome_unknown")
	}
	return nil
}

// These helpers are private persistence operations, not administrative APIs.
// No production caller installs/applies identity yet. The later typed gateway
// must include its consumed approval/job/audit in this same next-state commit.
func (g *Gateway) installIdentity(book identity.Book) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return fail("closed")
	}
	if g.state.WriteBlocked {
		return fail("recovery_required")
	}
	if g.state.Identity != nil {
		return fail("identity_initialized")
	}
	if _, e := book.MarshalPrivate(); e != nil {
		return fail("identity_invalid")
	}
	next := clone(g.state)
	if next.Schema < 3 {
		next.Schema = 3
	}
	next.Identity = &book
	if e := stateCapacity(next); e != nil {
		return e
	}
	g.identityRequired = true
	if e := writeIdentityMarker(g.path); e != nil {
		g.state.WriteBlocked = true
		g.cancelAllBackendPreflightsLocked()
		g.quarantineSTUNLocked()
		return e
	}
	if e := g.writer.Save(next); e != nil {
		g.state = next
		g.cancelInvalidBackendPreflightsLocked()
		g.state.WriteBlocked = true
		g.cancelAllBackendPreflightsLocked()
		g.quarantineSTUNLocked()
		return fail("outcome_unknown")
	}
	g.state = next
	g.cancelInvalidBackendPreflightsLocked()
	return nil
}

func (g *Gateway) CheckPrincipal(p Principal) error { return g.authorizePrincipal(p, false) }
func (g *Gateway) authorizePrincipal(p Principal, write bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.authorizeLocked(p, write)
}
func (g *Gateway) authorizeLocked(p Principal, write bool) error {
	if g.closed {
		return fail("closed")
	}
	if e := authorize(p, write); e != nil {
		return e
	}
	if g.state.Identity == nil {
		if g.identityRequired {
			return fail("unauthorized")
		}
		return nil
	}
	if g.state.WriteBlocked || p.IdentityEpoch != g.state.Identity.Epoch() || !g.liveAuthorityLocked(p) {
		return fail("unauthorized")
	}
	a, e := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil || a.Role != p.Role || a.Scoped != p.Scoped || len(a.ServiceNames) != len(p.ServiceNames) {
		return fail("unauthorized")
	}
	for _, name := range a.ServiceNames {
		if !p.ServiceNames[name] {
			return fail("unauthorized")
		}
	}
	return nil
}
func (g *Gateway) applyIdentity(actorID string, expected uint64, change identity.Change) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return fail("closed")
	}
	if g.state.WriteBlocked {
		return fail("recovery_required")
	}
	if g.state.Identity == nil {
		return fail("identity_uninitialized")
	}
	book, e := g.state.Identity.Apply(actorID, expected, change)
	if e != nil {
		return fail(e.Error())
	}
	next := clone(g.state)
	next.Identity = &book
	if e := stateCapacity(next); e != nil {
		return e
	}
	if e = g.writer.Save(next); e != nil {
		g.state = next
		g.cancelInvalidBackendPreflightsLocked()
		g.state.WriteBlocked = true
		g.cancelAllBackendPreflightsLocked()
		g.quarantineSTUNLocked()
		return fail("outcome_unknown")
	}
	g.state = next
	g.cancelInvalidBackendPreflightsLocked()
	return nil
}

func (g *Gateway) planIdentityMatchesLocked(p Principal, plan Plan) bool {
	version := uint64(0)
	if g.state.Identity != nil {
		version = g.state.Identity.Version()
	}
	return plan.authority == p.authority && plan.Actor == p.Actor && plan.Session == p.Session && plan.IdentityEpoch == p.IdentityEpoch && plan.AuthVersion == p.AuthVersion && plan.IdentityVersion == version
}

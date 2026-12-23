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
	OIDCData     json.RawMessage `json:"oidcData,omitempty"`
}

func (s diskState) MarshalJSON() ([]byte, error) {
	// Runtime observations never enter private state, clones, capacity, or backups.
	s.ForwardingDiagnostics = nil
	v := privateDiskEnvelope{plainDiskState: plainDiskState(s)}
	if s.Identity != nil {
		raw, e := s.Identity.MarshalPrivate()
		if e != nil {
			return nil, e
		}
		v.IdentityData = raw
	}
	if s.OIDC != nil {
		raw, e := json.Marshal(s.OIDC)
		if e != nil {
			return nil, e
		}
		v.OIDCData = raw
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
	if len(value.OIDCData) > 0 {
		d, e := decodeOIDCDisk(value.OIDCData)
		if e != nil {
			return e
		}
		s.OIDC = d
	}
	if d := s.FrontendDevices; d != nil {
		if !tlsStateSchema(s.Schema) || s.Identity == nil || s.Identity.Epoch() != d.Epoch {
			return fail("frontend_device_state_invalid")
		}
		if _, err := compileFrontendDeviceGate(d); err != nil {
			return err
		}
	}
	if s.NativeMCPOwnerMode != "" && (s.NativeMCPOwnerMode != nativeMCPOwnerOff || s.Identity == nil) {
		return fail("invalid_state")
	}
	return validateStateFeatureSchema(*s)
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
		if !ok || (!allowed[key] && key != "tlsListeners" && key != "frontendPairRenewal" && key != "frontendDeviceCerts" && key != "privateFiles" && key != "oidcData" && key != "dlna" && key != "rclone" && key != "webdavResources" && key != "wafBindings" && key != "ftp" && key != "passkeyData" && key != "terminal" && key != "deviceAuthorizations" && key != "cloudflared" && key != "docker" && key != "autoDNS" && key != "nativeMCPOwnerMode") {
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
	if value, exists := seen["frontendDeviceCerts"]; exists && (!tlsStateSchema(schema) || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("frontend_device_state_invalid")
	}
	if value, exists := seen["frontendPairRenewal"]; exists && (schema < 5 || bytes.Equal(bytes.TrimSpace(value), []byte("null")) || len(seen["identity"]) == 0) {
		return fail("frontend_acme_control_invalid")
	}
	if value, exists := seen["nativeMCPOwnerMode"]; exists {
		var mode string
		if !enrolledStateSchema(schema) || json.Unmarshal(value, &mode) != nil || mode != nativeMCPOwnerOff {
			return fail("invalid_state")
		}
	}
	if value, exists := seen["autoDNS"]; exists && (schema != autoDNSSchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("auto_state_invalid")
	}
	if schema >= 13 && schema <= 15 {
		return fail("historical_auth_format_unverified")
	}
	if _, exists := seen["tlsListeners"]; exists && !tlsStateSchema(schema) {
		return fail("invalid_state")
	}
	if tlsStateSchema(schema) {
		if value, exists := seen["tlsListeners"]; exists && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail("invalid_state")
		}
	}
	if value, exists := seen["privateFiles"]; exists && ((schema < privateFilesSchema || !supportedStateSchema(schema)) || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("feature_schema_invalid")
	}
	if value, exists := seen["webdavResources"]; exists && (schema < webdavFeatureSchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("feature_schema_invalid")
	}
	if value, exists := seen["docker"]; exists && (schema < dockerFeatureSchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("docker_state_invalid")
	}
	if value, exists := seen["terminal"]; exists && (schema < terminalFeatureSchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("terminal_state_invalid")
	}
	if value, exists := seen["ftp"]; exists && (schema < ftpFeatureSchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("ftp_state_invalid")
	}
	if value, exists := seen["dlna"]; exists && (schema < dlnaFeatureSchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("feature_schema_invalid")
	}
	if raw, present := seen["passkeyData"]; present && (schema < passkeyFeatureSchema || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))) {
		return fail("passkey_state_invalid")
	}
	if raw, present := seen["wafBindings"]; present && (schema < wafFeatureSchema || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))) {
		return fail("waf_state_invalid")
	}
	if raw, present := seen["oidcData"]; present && (schema < oidcFeatureSchema || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))) {
		return fail("oidc_state_invalid")
	}
	if value, exists := seen["rclone"]; exists && (schema < rcloneFeatureSchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("rclone_state_invalid")
	}
	if value, exists := seen["deviceAuthorizations"]; exists && (schema < deviceIdentitySchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("device_state_invalid")
	}
	if value, exists := seen["cloudflared"]; exists && (schema < cloudflaredFeatureSchema || bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
		return fail("cloudflared_state_invalid")
	}
	if enrolledStateSchema(schema) {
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
		if s.Identity != nil || enrolledStateSchema(s.Schema) {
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
	if e != nil || string(raw) != identityMarker || s.Identity == nil || (!enrolledStateSchema(s.Schema)) {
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

// installIdentity is a private persistence operation used by tests and by
// setup; the commit itself is enrollLocked.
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
	return g.enrollLocked(next)
}

// enrollLocked publishes the first identity. The marker goes down before the
// state, and any failure leaves the instance read-only until it is recovered.
// The caller holds g.mu and has checked that no identity exists yet.
func (g *Gateway) enrollLocked(next diskState) error {
	g.identityRequired = true
	if e := writeIdentityMarker(g.path); e != nil {
		g.state.WriteBlocked = true
		g.invalidateFileAccessLocked()
		g.refreshBusinessAuthLocked()
		g.cancelAllBackendPreflightsLocked()
		g.quarantineSTUNLocked()
		return e
	}
	if e := g.writer.Save(next); e != nil {
		g.state = next
		g.invalidateFileAccessLocked()
		g.refreshBusinessAuthLocked()
		g.cancelInvalidBackendPreflightsLocked()
		g.state.WriteBlocked = true
		g.invalidateFileAccessLocked()
		g.refreshBusinessAuthLocked()
		g.cancelAllBackendPreflightsLocked()
		g.quarantineSTUNLocked()
		return fail("outcome_unknown")
	}
	g.state = next
	g.invalidateFileAccessLocked()
	g.refreshBusinessAuthLocked()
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
		g.invalidateFileAccessLocked()
		g.refreshBusinessAuthLocked()
		g.cancelInvalidBackendPreflightsLocked()
		g.state.WriteBlocked = true
		g.invalidateFileAccessLocked()
		g.refreshBusinessAuthLocked()
		g.cancelAllBackendPreflightsLocked()
		g.quarantineSTUNLocked()
		return fail("outcome_unknown")
	}
	g.state = next
	g.invalidateFileAccessLocked()
	g.refreshBusinessAuthLocked()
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

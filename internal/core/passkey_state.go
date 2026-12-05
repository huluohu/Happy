package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/passkey"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

func passkeyObject(raw []byte, keys []string, out any) error {
	fields := map[string]bool{}
	for _, k := range keys {
		fields[k] = true
	}
	var values map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil || len(values) != len(keys) {
		return fail("passkey_state_invalid")
	}
	for _, v := range values {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fail("passkey_state_invalid")
		}
	}
	if strictObject(raw, fields, out) != nil {
		return fail("passkey_state_invalid")
	}
	return nil
}

const passkeyFeatureSchema = 27
const passkeyEnrollOperation = "identity.passkey.enroll"
const passkeyDeleteOperation = "identity.passkey.delete"

type passkeyRecord struct {
	DeviceID  string    `json:"deviceAuthorizationId,omitempty"`
	ID        string    `json:"id"`
	AccountID string    `json:"accountId"`
	Epoch     string    `json:"epoch"`
	Origin    string    `json:"origin"`
	RPID      string    `json:"rpId"`
	Label     string    `json:"label"`
	Data      []byte    `json:"data"`
	Created   time.Time `json:"created"`
	LastUsed  time.Time `json:"lastUsed"`
}
type passkeyDisk struct {
	Format  int             `json:"format"`
	Version uint64          `json:"version"`
	Records []passkeyRecord `json:"records"`
}

func (v *passkeyRecord) UnmarshalJSON(b []byte) error {
	type plain passkeyRecord
	keys := []string{"id", "accountId", "epoch", "origin", "rpId", "label", "data", "created", "lastUsed"}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil {
		return fail("passkey_state_invalid")
	}
	if _, has := fields["deviceAuthorizationId"]; has {
		keys = append(keys, "deviceAuthorizationId")
	}
	return passkeyObject(b, keys, (*plain)(v))
}
func (v *passkeyDisk) UnmarshalJSON(b []byte) error {
	type plain passkeyDisk
	return passkeyObject(b, []string{"format", "version", "records"}, (*plain)(v))
}
func passkeyLabel(v string) bool {
	if !utf8.ValidString(v) || len(v) < 1 || utf8.RuneCountInString(v) > 64 {
		return false
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
func parsePasskeyRecord(r passkeyRecord) (webauthn.Credential, error) {
	var c webauthn.Credential
	if len(r.Data) < 1 || len(r.Data) > 32<<10 || json.Unmarshal(r.Data, &c) != nil {
		return c, fail("passkey_state_invalid")
	}
	canonical, e := json.Marshal(c)
	if e != nil || !bytes.Equal(canonical, r.Data) || len(c.ID) < 1 || len(c.ID) > 1024 || len(c.PublicKey) < 1 || len(c.PublicKey) > 2048 || !c.Flags.UserPresent || !c.Flags.UserVerified || c.Flags.BackupState && !c.Flags.BackupEligible || c.Authenticator.CloneWarning {
		return c, fail("passkey_state_invalid")
	}
	if _, e = webauthncose.ParsePublicKey(c.PublicKey); e != nil {
		return c, fail("passkey_state_invalid")
	}
	return c, nil
}
func validatePasskeyState(s diskState) error {
	if s.Passkeys == nil {
		if s.Schema == passkeyFeatureSchema {
			return fail("passkey_state_invalid")
		}
		return nil
	}
	d := s.Passkeys
	if s.Schema < passkeyFeatureSchema || s.Identity == nil || d.Format != 1 || d.Version < 1 || d.Version > 9007199254740991 || d.Records == nil || len(d.Records) > 128 {
		return fail("passkey_state_invalid")
	}
	ids, keys, counts := map[string]bool{}, map[string]bool{}, map[string]int{}
	accounts := map[string]bool{}
	for _, a := range s.Identity.Accounts() {
		accounts[a.ID] = true
	}
	for _, r := range d.Records {
		if r.DeviceID != "" && (s.Schema < deviceIdentitySchema || !deviceAuthorizationID(r.DeviceID)) {
			return fail("device_state_invalid")
		}
		if !frontendHex(r.ID, 24) || !frontendHex(r.AccountID, 32) || !frontendHex(r.Epoch, 32) || !accounts[r.AccountID] || ids[r.ID] || !passkeyLabel(r.Label) || r.Created.IsZero() || !r.LastUsed.IsZero() && r.LastUsed.Before(r.Created) {
			return fail("passkey_state_invalid")
		}
		m, e := passkey.New(passkey.Config{Origin: r.Origin, RPID: r.RPID})
		if e != nil {
			return fail("passkey_state_invalid")
		}
		m.Close()
		c, e := parsePasskeyRecord(r)
		if e != nil {
			return e
		}
		sum := sha256.Sum256(c.ID)
		k := r.RPID + "/" + hex.EncodeToString(sum[:])
		if keys[k] {
			return fail("passkey_state_invalid")
		}
		keys[k] = true
		ids[r.ID] = true
		counts[r.AccountID]++
		if counts[r.AccountID] > 8 {
			return fail("passkey_state_invalid")
		}
	}
	return nil
}
func (g *Gateway) passkeyVersionLocked() uint64 {
	if g.state.Passkeys == nil {
		return 0
	}
	return g.state.Passkeys.Version
}
func passkeyCredentialDigest(r passkeyRecord) string {
	h := sha256.Sum256(r.Data)
	return hex.EncodeToString(h[:])
}

type PasskeyDevice struct {
	ID             string    `json:"id"`
	Label          string    `json:"label"`
	Origin         string    `json:"origin"`
	RPID           string    `json:"rpId"`
	Active         bool      `json:"active"`
	BackupEligible bool      `json:"backupEligible"`
	BackupState    bool      `json:"backupState"`
	Created        time.Time `json:"created"`
	LastUsed       time.Time `json:"lastUsed"`
}
type PasskeyView struct {
	Available       bool            `json:"available"`
	Version         uint64          `json:"version"`
	IdentityVersion uint64          `json:"identityVersion"`
	Origin          string          `json:"origin"`
	RPID            string          `json:"rpId"`
	Devices         []PasskeyDevice `json:"devices"`
}

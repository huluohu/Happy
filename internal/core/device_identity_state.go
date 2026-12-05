package core

import (
	"encoding/json"
	"happy.local/happy/internal/jsonbound"
	"happy.local/happy/internal/passkey"
	"strings"
	"time"
	"unicode/utf8"
)

const deviceIdentitySchema = 32
const deviceApproveOperation = "identity.device.approve"
const deviceRevokeOperation = "identity.device.revoke"

func deviceOperation(op string) bool {
	return op == deviceApproveOperation || op == deviceRevokeOperation
}
func deviceAuthorizationID(s string) bool {
	return strings.HasPrefix(s, "dev-") && validWOLHex(strings.TrimPrefix(s, "dev-"), 32)
}

type deviceAuthorizationDisk struct {
	Format  int                        `json:"format"`
	Version uint64                     `json:"version"`
	Records []deviceAuthorizationGrant `json:"records"`
}
type deviceAuthorizationGrant struct {
	ID              string    `json:"id"`
	PasskeyID       string    `json:"passkeyId"`
	AccountID       string    `json:"accountId"`
	Epoch           string    `json:"epoch"`
	AuthVersion     uint64    `json:"authVersion"`
	Role            string    `json:"role"`
	Scoped          bool      `json:"scoped"`
	ServiceNames    []string  `json:"serviceNames"`
	Label           string    `json:"label"`
	KeyDigest       string    `json:"keyDigest"`
	Origin          string    `json:"origin"`
	RPID            string    `json:"rpId"`
	Created         time.Time `json:"created"`
	Expires         time.Time `json:"expires"`
	PlanID          string    `json:"planId"`
	JobID           string    `json:"jobId"`
	Digest          string    `json:"digest"`
	Revoked         bool      `json:"revoked"`
	RevokedAt       time.Time `json:"revokedAt"`
	RevokeOperation string    `json:"revokeOperation"`
	RevokePlanID    string    `json:"revokePlanId"`
	RevokeJobID     string    `json:"revokeJobId"`
	RevokeDigest    string    `json:"revokeDigest"`
}

func deviceExactObject(raw []byte, keys []string, out any) error {
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return fail("device_state_invalid")
	}
	if passkeyObject(raw, keys, out) != nil {
		return fail("device_state_invalid")
	}
	return nil
}
func (v *deviceAuthorizationDisk) UnmarshalJSON(raw []byte) error {
	type plain deviceAuthorizationDisk
	return deviceExactObject(raw, []string{"format", "version", "records"}, (*plain)(v))
}
func (v *deviceAuthorizationGrant) UnmarshalJSON(raw []byte) error {
	type plain deviceAuthorizationGrant
	return deviceExactObject(raw, []string{"id", "passkeyId", "accountId", "epoch", "authVersion", "role", "scoped", "serviceNames", "label", "keyDigest", "origin", "rpId", "created", "expires", "planId", "jobId", "digest", "revoked", "revokedAt", "revokeOperation", "revokePlanId", "revokeJobId", "revokeDigest"}, (*plain)(v))
}
func validDeviceJob(j Job) bool {
	if !deviceOperation(j.Operation) {
		return true
	}
	if !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !validWOLHex(j.Digest, 64) || !deviceAuthorizationID(j.Service) || !(validWOLHex(j.Actor, 64) || strings.HasPrefix(j.Actor, "actor-") && validWOLHex(strings.TrimPrefix(j.Actor, "actor-"), 24)) || j.Version > configurationMaxVersion || j.At.IsZero() || j.At.Location() != time.UTC || j.RestoreVersion != 0 || j.WOL != nil || j.STUN != nil || j.Rclone != nil || j.SessionSelection != nil {
		return false
	}
	return j.Status == "succeeded" && j.Code == "" || j.Status == "unknown" && (j.Code == "persistence_uncertain" || j.Code == "interrupted")
}
func validateDeviceJobJSON(raw []byte, j Job) error {
	keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at"}
	values, e := wolExactObject(raw, append(append([]string{}, keys...), "code"), keys)
	if e != nil || !validDeviceJob(j) {
		return fail("device_receipt_invalid")
	}
	_, has := values["code"]
	if has != (j.Status == "unknown") {
		return fail("device_receipt_invalid")
	}
	return nil
}
func taggedDeviceJob(raw []byte) bool {
	// Reuse the existing streaming detector's key handling, not a duplicate-losing map.
	return taggedIdentityDeviceOperation(raw)
}
func validateDeviceIdentityState(s diskState) error {
	ids, plans := map[string]int{}, map[string]int{}
	deviceJobs := map[string]Job{}
	for _, j := range s.Jobs {
		ids[j.ID]++
		plans[j.PlanID]++
		if !validDeviceJob(j) {
			return fail("device_receipt_invalid")
		}
		if deviceOperation(j.Operation) {
			deviceJobs[j.ID] = j
		}
	}
	if s.DeviceAuthorizations == nil {
		if s.Schema == deviceIdentitySchema || len(deviceJobs) > 0 {
			return fail("device_state_invalid")
		}
		if s.Passkeys != nil {
			for _, r := range s.Passkeys.Records {
				if r.DeviceID != "" {
					return fail("device_state_invalid")
				}
			}
		}
		return nil
	}
	d := s.DeviceAuthorizations
	if s.Schema < deviceIdentitySchema || s.Identity == nil || s.Passkeys == nil || d.Format != 1 || d.Version < 1 || d.Version > configurationMaxVersion || d.Records == nil || len(d.Records) > 10000 {
		return fail("device_state_invalid")
	}
	grants, keys := map[string]deviceAuthorizationGrant{}, map[string]bool{}
	pk := map[string]passkeyRecord{}
	for _, r := range s.Passkeys.Records {
		pk[r.ID] = r
	}
	seenJobs := map[string]bool{}
	origins := map[string]bool{}
	for _, r := range d.Records {
		if !deviceAuthorizationID(r.ID) || !validWOLHex(r.PasskeyID, 48) || !validWOLHex(r.AccountID, 64) || !validWOLHex(r.Epoch, 64) || r.AuthVersion < 1 || r.AuthVersion > configurationMaxVersion || r.Role != "owner" || r.Scoped || r.ServiceNames == nil || len(r.ServiceNames) != 0 || !passkeyLabel(r.Label) || !validWOLHex(r.KeyDigest, 64) || r.Created.IsZero() || r.Created.Location() != time.UTC || r.Expires.Location() != time.UTC || !r.Expires.After(r.Created) || r.Expires.Sub(r.Created) > 24*time.Hour || !validWOLHex(r.PlanID, 48) || !validWOLHex(r.JobID, 48) || !validWOLHex(r.Digest, 64) {
			return fail("device_state_invalid")
		}
		if _, found := grants[r.ID]; found || keys[r.PasskeyID] {
			return fail("device_state_invalid")
		}
		grants[r.ID] = r
		keys[r.PasskeyID] = true
		if r.Digest != deviceGrantApprovalDigest(r, r.PlanID) {
			return fail("device_state_invalid")
		}
		pair := r.Origin + "\x00" + r.RPID
		if !origins[pair] {
			m, e := passkey.New(passkey.Config{Origin: r.Origin, RPID: r.RPID})
			if e != nil {
				return fail("device_state_invalid")
			}
			m.Close()
			origins[pair] = true
		}
		if !strings.HasPrefix(r.Origin, "https://") {
			return fail("device_state_invalid")
		}
		approval, ok := deviceJobs[r.JobID]
		if !ok || ids[approval.ID] != 1 || plans[approval.PlanID] != 1 || approval.Operation != deviceApproveOperation || approval.Service != r.ID || approval.PlanID != r.PlanID || approval.Actor != r.AccountID || approval.Digest != r.Digest || approval.Version > s.Version {
			return fail("device_state_invalid")
		}
		seenJobs[approval.ID] = true
		if p, found := pk[r.PasskeyID]; found {
			digest, e := deviceIdentityKeyDigest(p)
			if r.Revoked || p.DeviceID != r.ID || p.AccountID != r.AccountID || p.Epoch != r.Epoch || p.Origin != r.Origin || p.RPID != r.RPID || digest != r.KeyDigest || e != nil {
				return fail("device_state_invalid")
			}
		} else if !r.Revoked {
			return fail("device_state_invalid")
		}
		if r.Revoked {
			if r.RevokeOperation == deviceRevokeOperation && r.RevokeDigest != deviceGrantRevocationDigest(r, r.RevokePlanID) {
				return fail("device_state_invalid")
			}
			if r.RevokedAt.IsZero() || r.RevokedAt.Before(r.Created) || r.RevokedAt.Location() != time.UTC || !validWOLHex(r.RevokeJobID, 48) || !validWOLHex(r.RevokePlanID, 48) || !validWOLHex(r.RevokeDigest, 64) {
				return fail("device_state_invalid")
			}
			found := false
			for _, j := range s.Jobs {
				if j.ID == r.RevokeJobID {
					if found || j.Actor != r.AccountID || j.PlanID != r.RevokePlanID || j.Digest != r.RevokeDigest || j.Operation != r.RevokeOperation || (j.Operation != deviceRevokeOperation && j.Operation != passkeyDeleteOperation) || j.Operation == deviceRevokeOperation && j.Service != r.ID {
						return fail("device_state_invalid")
					}
					found = true
					seenJobs[j.ID] = true
				}
			}
			if !found {
				return fail("device_state_invalid")
			}
		} else if !r.RevokedAt.IsZero() || r.RevokeOperation != "" || r.RevokeJobID != "" || r.RevokePlanID != "" || r.RevokeDigest != "" {
			return fail("device_state_invalid")
		}
	}
	for _, p := range s.Passkeys.Records {
		if p.DeviceID != "" {
			r, ok := grants[p.DeviceID]
			if !ok || r.PasskeyID != p.ID {
				return fail("device_state_invalid")
			}
		}
	}
	for _, j := range deviceJobs {
		if !seenJobs[j.ID] || !validWOLHex(j.Actor, 64) || ids[j.ID] != 1 || plans[j.PlanID] != 1 {
			return fail("device_state_invalid")
		}
		count := 0
		for k, id := range s.Keys {
			if id == j.ID {
				if !strings.HasPrefix(k, j.Actor+":k-") || !validWOLHex(strings.TrimPrefix(k, j.Actor+":k-"), 32) {
					return fail("device_state_invalid")
				}
				count++
			}
		}
		if count != 1 {
			return fail("device_state_invalid")
		}
	}
	return nil
}
func taggedIdentityDeviceOperation(raw []byte) bool {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return false
	}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return false
		}
		key, ok := token.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		var op string
		if strings.EqualFold(key, "operation") && json.Unmarshal(value, &op) == nil && deviceOperation(op) {
			return true
		}
	}
	return false
}

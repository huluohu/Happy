package core

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

func (v *rcloneGuard) UnmarshalJSON(raw []byte) error {
	keys := []string{"directory", "componentSha256"}
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return fail("rclone_state_invalid")
	}
	type plain rcloneGuard
	var p plain
	if json.Unmarshal(raw, &p) != nil {
		return fail("rclone_state_invalid")
	}
	*v = rcloneGuard(p)
	if !strings.HasPrefix(v.Directory, "rclone-") || !validWOLHex(strings.TrimPrefix(v.Directory, "rclone-"), 32) || !validWOLHex(v.ComponentSHA256, 64) {
		return fail("rclone_state_invalid")
	}
	return nil
}
func (v *RcloneIntent) UnmarshalJSON(raw []byte) error {
	keys := []string{"componentJobId", "componentPlanId", "componentDigest", "source", "destinationId", "resultVerified"}
	values, e := wolExactObject(raw, keys, keys)
	if e != nil {
		return fail("rclone_receipt_invalid")
	}
	sourceKeys := []string{"id", "name", "bytes", "sha256", "revision", "trashed"}
	if _, e = wolExactObject(values["source"], sourceKeys, sourceKeys); e != nil {
		return fail("rclone_receipt_invalid")
	}
	type plain RcloneIntent
	var p plain
	if json.Unmarshal(raw, &p) != nil {
		return fail("rclone_receipt_invalid")
	}
	*v = RcloneIntent(p)
	return nil
}
func validRcloneJob(j Job) bool {
	if j.Operation != rcloneCopyOperation {
		return j.Rclone == nil
	}
	r := j.Rclone
	if r == nil || !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !validWOLHex(j.Digest, 64) || j.Actor == "" || len(j.Actor) > 256 || !utf8.ValidString(j.Actor) || j.Service != "" || j.WOL != nil || j.STUN != nil || j.SessionSelection != nil || j.RestoreVersion != 0 || j.Version > configurationMaxVersion || j.At.IsZero() || j.At.Location().String() != "UTC" {
		return false
	}
	if !validWOLHex(r.ComponentJobID, 32) || !validWOLHex(r.ComponentPlanID, 32) || !validWOLHex(r.ComponentDigest, 64) || !validWOLHex(r.DestinationID, 32) || !strings.HasPrefix(r.Source.ID, "f-") || !validWOLHex(strings.TrimPrefix(r.Source.ID, "f-"), 32) || r.Source.Revision == 0 || r.Source.Trashed || r.Source.Bytes < 0 || r.Source.Bytes > 16<<20 || !validWOLHex(r.Source.SHA256, 64) || r.Source.Name == "" || len(r.Source.Name) > 200 || !utf8.ValidString(r.Source.Name) || strings.ContainsAny(r.Source.Name, "/\\:\r\n\x00") {
		return false
	}
	return (j.Status == "running" && j.Code == "" && !r.ResultVerified) || (j.Status == "succeeded" && j.Code == "" && r.ResultVerified) || (j.Status == "unknown" && (j.Code == "rclone_outcome_unknown" || j.Code == "interrupted" || j.Code == "persistence_uncertain"))
}
func taggedRcloneJob(raw []byte) bool {
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) != nil {
		return false
	}
	for k, v := range probe {
		if strings.EqualFold(k, "rclone") {
			return true
		}
		if strings.EqualFold(k, "operation") {
			var op string
			json.Unmarshal(v, &op)
			if op == rcloneCopyOperation {
				return true
			}
		}
	}
	return false
}
func validateRcloneJobJSON(raw []byte, j Job) error {
	keys := []string{"operation", "planId", "id", "actor", "digest", "status", "version", "at", "rclone"}
	allowed := append(append([]string{}, keys...), "code")
	values, e := wolExactObject(raw, allowed, keys)
	if e != nil || !validRcloneJob(j) {
		return fail("rclone_receipt_invalid")
	}
	_, code := values["code"]
	if code != (j.Status == "unknown") {
		return fail("rclone_receipt_invalid")
	}
	return nil
}
func validateRcloneState(s diskState) error {
	any := false
	for _, j := range s.Jobs {
		if !validRcloneJob(j) {
			return fail("rclone_receipt_invalid")
		}
		if j.Operation == rcloneCopyOperation {
			any = true
			if s.Rclone == nil || s.Schema < rcloneFeatureSchema {
				return fail("rclone_state_invalid")
			}
			keys := 0
			for key, jid := range s.Keys {
				if jid == j.ID {
					if !strings.HasPrefix(key, j.Actor+":k-") || !validWOLHex(strings.TrimPrefix(key, j.Actor+":k-"), 32) {
						return fail("rclone_state_invalid")
					}
					keys++
				}
			}
			if keys != 1 {
				return fail("rclone_state_invalid")
			}
		}
	}
	if s.Rclone == nil {
		if any || s.Schema == rcloneFeatureSchema {
			return fail("rclone_state_invalid")
		}
		return nil
	}
	if !any || s.Schema < rcloneFeatureSchema || s.Identity == nil {
		return fail("rclone_state_invalid")
	}
	v := s.Rclone
	if !strings.HasPrefix(v.Directory, "rclone-") || !validWOLHex(strings.TrimPrefix(v.Directory, "rclone-"), 32) || !validWOLHex(v.ComponentSHA256, 64) {
		return fail("rclone_state_invalid")
	}
	return nil
}

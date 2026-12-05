package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/cloudflaredmanager"
	"strings"
	"time"
)

func (v *cloudflaredDisk) UnmarshalJSON(raw []byte) error {
	if _, e := wolExactObject(raw, []string{"version", "services"}, []string{"version", "services"}); e != nil {
		return fail("cloudflared_state_invalid")
	}
	type plain cloudflaredDisk
	var next plain
	if json.Unmarshal(raw, &next) != nil {
		return fail("cloudflared_state_invalid")
	}
	*v = cloudflaredDisk(next)
	return nil
}
func (v *cloudflaredRecord) UnmarshalJSON(raw []byte) error {
	keys := []string{"name", "sourceService", "definition", "revision", "ownerID", "identityEpoch", "credentialSHA256", "componentSHA256", "sourceSHA256", "planID", "jobID", "digest"}
	fields, e := wolExactObject(raw, keys, keys)
	if e != nil {
		return fail("cloudflared_state_invalid")
	}
	dkeys := []string{"tunnelID", "hostname", "origin", "originHost"}
	if _, e = wolExactObject(fields["definition"], dkeys, dkeys); e != nil {
		return fail("cloudflared_state_invalid")
	}
	type plain cloudflaredRecord
	var next plain
	if json.Unmarshal(raw, &next) != nil {
		return fail("cloudflared_state_invalid")
	}
	*v = cloudflaredRecord(next)
	return nil
}
func validCloudflaredJob(j Job) bool {
	if !cloudflaredOperation(j.Operation) {
		return true
	}
	if !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !validWOLHex(j.Digest, 64) || !namePattern.MatchString(j.Service) || !(validWOLHex(j.Actor, 64) || strings.HasPrefix(j.Actor, "actor-") && validWOLHex(strings.TrimPrefix(j.Actor, "actor-"), 24)) || j.Version > configurationMaxVersion || j.At.IsZero() || j.At.Location() != time.UTC || j.RestoreVersion != 0 || j.WOL != nil || j.STUN != nil || j.SessionSelection != nil || j.Rclone != nil {
		return false
	}
	return j.Status == "succeeded" && j.Code == "" || j.Status == "unknown" && (j.Code == "persistence_uncertain" || j.Code == "interrupted")
}
func validateCloudflaredJobJSON(raw []byte, j Job) error {
	keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at"}
	fields, e := wolExactObject(raw, append(append([]string{}, keys...), "code"), keys)
	if e != nil || !validCloudflaredJob(j) {
		return fail("cloudflared_receipt_invalid")
	}
	_, has := fields["code"]
	if has != (j.Status == "unknown") {
		return fail("cloudflared_receipt_invalid")
	}
	return nil
}
func taggedCloudflaredJob(raw []byte) bool {
	// Stream every key: a duplicate/alias hidden by map decoding still enters the
	// exact codec instead of falling back to a permissive legacy operation.
	return taggedOperationJSON(raw, cloudflaredPrepareOperation) || taggedOperationJSON(raw, cloudflaredStartOperation) || taggedOperationJSON(raw, cloudflaredStopOperation)
}
func validateCloudflaredState(s diskState) error {
	has := false
	ids, plans := map[string]int{}, map[string]int{}
	for _, j := range s.Jobs {
		ids[j.ID]++
		plans[j.PlanID]++
	}
	for _, j := range s.Jobs {
		if !validCloudflaredJob(j) {
			return fail("cloudflared_receipt_invalid")
		}
		if !cloudflaredOperation(j.Operation) {
			continue
		}
		has = true
		if s.Schema < cloudflaredFeatureSchema || s.Cloudflared == nil || ids[j.ID] != 1 || plans[j.PlanID] != 1 || !validWOLHex(j.Actor, 64) || j.Version > s.Version {
			return fail("cloudflared_state_invalid")
		}
		count := 0
		for key, id := range s.Keys {
			if id == j.ID {
				if !strings.HasPrefix(key, j.Actor+":k-") || !validWOLHex(strings.TrimPrefix(key, j.Actor+":k-"), 32) {
					return fail("cloudflared_state_invalid")
				}
				count++
			}
		}
		if count != 1 {
			return fail("cloudflared_state_invalid")
		}
	}
	if s.Cloudflared == nil {
		if has || s.Schema == cloudflaredFeatureSchema {
			return fail("cloudflared_state_invalid")
		}
		return nil
	}
	d := s.Cloudflared
	if s.Schema < cloudflaredFeatureSchema || s.Identity == nil || d.Version < 1 || d.Version > configurationMaxVersion || d.Services == nil || len(d.Services) < 1 || len(d.Services) > 16 {
		return fail("cloudflared_state_invalid")
	}
	names := map[string]bool{}
	for _, r := range d.Services {
		if !namePattern.MatchString(r.Name) || names[r.Name] || !namePattern.MatchString(r.SourceService) || cloudflaredmanager.ValidateDefinition(r.Definition) != nil || r.Revision < 1 || r.Revision > d.Version || !validWOLHex(r.OwnerID, 64) || !validWOLHex(r.IdentityEpoch, 64) || !validWOLHex(r.CredentialSHA256, 64) || !validWOLHex(r.ComponentSHA256, 64) || !validWOLHex(r.SourceSHA256, 64) || !validWOLHex(r.PlanID, 48) || !validWOLHex(r.JobID, 48) || !validWOLHex(r.Digest, 64) {
			return fail("cloudflared_state_invalid")
		}
		names[r.Name] = true
		found := false
		for _, j := range s.Jobs {
			if j.ID == r.JobID || j.PlanID == r.PlanID {
				if found || j.ID != r.JobID || j.PlanID != r.PlanID || j.Actor != r.OwnerID || j.Digest != r.Digest || j.Service != r.Name || !cloudflaredOperation(j.Operation) {
					return fail("cloudflared_state_invalid")
				}
				found = true
			}
		}
		if !found {
			return fail("cloudflared_state_invalid")
		}
	}
	return nil
}

func taggedOperationJSON(raw []byte, operation string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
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
		if strings.EqualFold(key, "operation") && json.Unmarshal(value, &op) == nil && op == operation {
			return true
		}
	}
	return false
}

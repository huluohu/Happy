package core

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
)

func taggedDLNAJob(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		if k, ok := key.(string); ok && strings.EqualFold(k, "operation") {
			var operation string
			if json.Unmarshal(value, &operation) == nil && (operation == dlnaStartOperation || operation == dlnaStopOperation) {
				return true
			}
		}
	}
	return false
}
func validDLNAJob(j Job) bool {
	if j.Operation != dlnaStartOperation && j.Operation != dlnaStopOperation {
		return true
	}
	if !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !validWOLHex(j.Digest, 64) || !namePattern.MatchString(j.Service) || j.Actor == "" || len(j.Actor) > 256 || j.At.IsZero() || j.At.Location() != time.UTC || j.Version > configurationMaxVersion || j.RestoreVersion != 0 || j.WOL != nil || j.STUN != nil || j.SessionSelection != nil {
		return false
	}
	switch j.Status {
	case "running", "succeeded":
		return j.Code == ""
	case "failed":
		return j.Code == "dlna_listener_unavailable" || j.Operation == dlnaStartOperation && j.Code == errDLNAFolderChanged.Error()
	case "unknown":
		return j.Code == "interrupted" || j.Code == "persistence_uncertain"
	}
	return false
}
func decodeDLNAJob(raw []byte, j *Job) error {
	keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at", "code"}
	required := keys[:9]
	fields, e := wolExactObject(raw, keys, required)
	if e != nil {
		return fail("dlna_receipt_invalid")
	}
	type plain Job
	var v plain
	if e = json.Unmarshal(raw, &v); e != nil {
		return e
	}
	out := Job(v)
	if !validDLNAJob(out) {
		return fail("dlna_receipt_invalid")
	}
	_, present := fields["code"]
	if present != (out.Status == "failed" || out.Status == "unknown") {
		return fail("dlna_receipt_invalid")
	}
	*j = out
	return nil
}

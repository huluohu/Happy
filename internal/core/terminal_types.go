package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/terminalmanager"
	"strings"
	"time"
)

const terminalFeatureSchema = 31
const terminalStartOperation = "terminal.start"
const terminalStopOperation = "terminal.stop"
const terminalEndOperation = "terminal.end"

func terminalOperation(s string) bool {
	return s == terminalStartOperation || s == terminalStopOperation
}

type TerminalDraft struct {
	Operation string `json:"operation"`
	Profile   string `json:"profile"`
	SessionID string `json:"sessionId"`
	Version   uint64 `json:"version"`
	Rows      uint16 `json:"rows"`
	Cols      uint16 `json:"cols"`
}
type TerminalReview struct {
	ID              string                     `json:"id"`
	Operation       string                     `json:"operation"`
	SessionID       string                     `json:"sessionId"`
	Profile         terminalmanager.Descriptor `json:"profile"`
	Version         uint64                     `json:"version"`
	ConfigVersion   uint64                     `json:"configVersion"`
	IdentityVersion uint64                     `json:"identityVersion"`
	Rows            uint16                     `json:"rows"`
	Cols            uint16                     `json:"cols"`
	Expires         time.Time                  `json:"expires"`
	Digest          string                     `json:"digest"`
}
type terminalRecord struct {
	ID            string `json:"id"`
	Profile       string `json:"profile"`
	ProgramSHA256 string `json:"programSHA256"`
	Binding       string `json:"binding"`
	OwnerID       string `json:"ownerId"`
	IdentityEpoch string `json:"identityEpoch"`
	StartJobID    string `json:"startJobId"`
	Revision      uint64 `json:"revision"`
	Phase         string `json:"phase"`
}
type terminalDisk struct {
	Version uint64           `json:"version"`
	Records []terminalRecord `json:"records"`
}
type TerminalTicket struct {
	Token     string    `json:"token"`
	SessionID string    `json:"sessionId"`
	Expires   time.Time `json:"expires"`
}
type TerminalSessionStatus struct {
	ID            string `json:"id"`
	Profile       string `json:"profile"`
	ProgramSHA256 string `json:"programSHA256"`
	Binding       string `json:"binding"`
	Phase         string `json:"phase"`
	Runtime       string `json:"runtime"`
}
type TerminalStatus struct {
	Available bool                         `json:"available"`
	Version   uint64                       `json:"version"`
	Profiles  []terminalmanager.Descriptor `json:"profiles"`
	Sessions  []TerminalSessionStatus      `json:"sessions"`
	Remaining int                          `json:"remaining"`
	Isolation string                       `json:"isolation"`
}

func terminalClosed(raw []byte, keys []string, out any) error {
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return fail("terminal_state_invalid")
	}
	if json.Unmarshal(raw, out) != nil {
		return fail("terminal_state_invalid")
	}
	return nil
}
func (r *terminalRecord) UnmarshalJSON(raw []byte) error {
	type plain terminalRecord
	return terminalClosed(raw, []string{"id", "profile", "programSHA256", "binding", "ownerId", "identityEpoch", "startJobId", "revision", "phase"}, (*plain)(r))
}
func (d *terminalDisk) UnmarshalJSON(raw []byte) error {
	type plain terminalDisk
	return terminalClosed(raw, []string{"version", "records"}, (*plain)(d))
}
func (d *TerminalDraft) UnmarshalJSON(raw []byte) error {
	type plain TerminalDraft
	return terminalClosed(raw, []string{"operation", "profile", "sessionId", "version", "rows", "cols"}, (*plain)(d))
}
func taggedTerminalJob(raw []byte) bool {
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
			var op string
			if json.Unmarshal(value, &op) == nil && terminalOperation(op) {
				return true
			}
		}
	}
	return false
}
func validTerminalJob(j Job) bool {
	if !terminalOperation(j.Operation) {
		return true
	}
	if !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !validWOLHex(j.Service, 48) || !validWOLHex(j.Digest, 64) || !(validWOLHex(j.Actor, 64) || (strings.HasPrefix(j.Actor, "actor-") && validWOLHex(strings.TrimPrefix(j.Actor, "actor-"), 24))) || j.Version > configurationMaxVersion || j.At.IsZero() || j.At.Location() != time.UTC || j.RestoreVersion != 0 || j.Rclone != nil || j.STUN != nil || j.WOL != nil || j.SessionSelection != nil {
		return false
	}
	switch j.Status {
	case "running", "succeeded":
		return j.Code == ""
	case "failed":
		return j.Code == "terminal_process_unavailable"
	case "unknown":
		return j.Code == "interrupted" || j.Code == "persistence_uncertain"
	}
	return false
}
func decodeTerminalJob(raw []byte, j *Job) error {
	keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at", "code"}
	fields, e := wolExactObject(raw, keys, keys[:9])
	if e != nil {
		return fail("terminal_receipt_invalid")
	}
	type plain Job
	var out plain
	if json.Unmarshal(raw, &out) != nil || !validTerminalJob(Job(out)) {
		return fail("terminal_receipt_invalid")
	}
	_, code := fields["code"]
	if code != (out.Status == "unknown" || out.Status == "failed") {
		return fail("terminal_receipt_invalid")
	}
	*j = Job(out)
	return nil
}
func validateTerminalState(s diskState) error {
	if s.Schema == terminalFeatureSchema && s.Terminal == nil {
		return fail("terminal_state_invalid")
	}
	has := s.Terminal != nil
	for _, j := range s.Jobs {
		has = has || terminalOperation(j.Operation)
	}
	if !has {
		return nil
	}
	if s.Schema < terminalFeatureSchema || s.Identity == nil || s.Terminal == nil || s.Terminal.Version < 1 || s.Terminal.Version > configurationMaxVersion || s.Terminal.Records == nil || len(s.Terminal.Records) > 64 {
		return fail("terminal_state_invalid")
	}
	records := map[string]terminalRecord{}
	for _, r := range s.Terminal.Records {
		if !validWOLHex(r.ID, 48) || !namePattern.MatchString(r.Profile) || !validWOLHex(r.ProgramSHA256, 64) || !validWOLHex(r.Binding, 64) || !validWOLHex(r.OwnerID, 64) || !validWOLHex(r.IdentityEpoch, 64) || !validWOLHex(r.StartJobID, 48) || r.Revision < 1 || r.Revision > s.Terminal.Version || r.Phase != "starting" && r.Phase != "ready" && r.Phase != "closed" {
			return fail("terminal_state_invalid")
		}
		if _, ok := records[r.ID]; ok {
			return fail("terminal_state_invalid")
		}
		records[r.ID] = r
	}
	ids := map[string]bool{}
	plans := map[string]bool{}
	starts := map[string]bool{}
	for _, j := range s.Jobs {
		if !terminalOperation(j.Operation) {
			continue
		}
		r, ok := records[j.Service]
		if !ok || !validTerminalJob(j) || j.Actor != r.OwnerID || ids[j.ID] || plans[j.PlanID] {
			return fail("terminal_state_invalid")
		}
		ids[j.ID] = true
		plans[j.PlanID] = true
		if j.Operation == terminalStartOperation {
			if j.ID != r.StartJobID || starts[r.ID] {
				return fail("terminal_state_invalid")
			}
			starts[r.ID] = true
		}
	}
	for id := range records {
		if !starts[id] {
			return fail("terminal_state_invalid")
		}
	}
	return nil
}
func terminalPrivateAuditJobs(jobs []Job) map[string]string {
	out := map[string]string{}
	for _, j := range jobs {
		if terminalOperation(j.Operation) {
			out[j.ID] = j.Actor
		}
	}
	return out
}
func terminalPrivateAuditAllowed(p Principal, a Audit, jobs map[string]string) bool {
	owner, private := jobs[a.JobID]
	if !terminalOperation(a.Action) && a.Action != terminalEndOperation && !private {
		return true
	}
	return private && auditFullAccess(p) && p.Actor == owner && a.Actor == owner
}

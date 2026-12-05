package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/ftpservice"
	"happy.local/happy/internal/webdavservice"
	"reflect"
	"strings"
	"time"
)

const ftpFeatureSchema = 26
const ftpStartOperation = "ftp.start"
const ftpStopOperation = "ftp.stop"

type FTPSubject struct {
	Username  string `json:"username"`
	SubjectID string `json:"subjectId"`
}
type FTPRecord struct {
	Name              string               `json:"name"`
	Revision          uint64               `json:"revision"`
	Enabled           bool                 `json:"enabled"`
	Phase             string               `json:"phase"`
	OwnerID           string               `json:"ownerId"`
	IdentityEpoch     string               `json:"identityEpoch"`
	ResourceID        string               `json:"resourceId"`
	Subjects          []FTPSubject         `json:"subjects"`
	Limits            webdavservice.Limits `json:"limits"`
	Config            ftpservice.Config    `json:"config"`
	Certificate       string               `json:"certificate"`
	CertificateSHA256 string               `json:"certificateSHA256"`
	MaterialID        string               `json:"materialId"`
	MaterialRevision  uint64               `json:"materialRevision"`
	LeafSHA256        string               `json:"leafSHA256"`
	Digest            string               `json:"digest"`
}
type ftpDisk struct {
	Version  uint64      `json:"version"`
	Services []FTPRecord `json:"services"`
}
type FTPDraft struct {
	Name        string            `json:"name"`
	Version     uint64            `json:"version"`
	Config      ftpservice.Config `json:"config"`
	AuthStageID string            `json:"authStageId"`
	Certificate string            `json:"certificate"`
	MaterialID  string            `json:"materialId"`
}
type FTPReview struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Operation       string    `json:"operation"`
	Version         uint64    `json:"version"`
	ConfigVersion   uint64    `json:"configVersion"`
	IdentityVersion uint64    `json:"identityVersion"`
	Digest          string    `json:"digest"`
	Expires         time.Time `json:"expires"`
	Record          FTPRecord `json:"record"`
}
type FTPServiceState struct {
	FTPRecord
	Runtime   string                        `json:"runtime"`
	Address   string                        `json:"address,omitempty"`
	Occupancy *ftpservice.ListenerOccupancy `json:"occupancy,omitempty"`
}
type FTPStatus struct {
	Version        uint64            `json:"version"`
	Services       []FTPServiceState `json:"services"`
	CredentialMode string            `json:"credentialMode"`
	TLSMode        string            `json:"tlsMode"`
}

func ftpHash(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func ftpRecordDigest(r FTPRecord) string {
	r.Enabled = false
	r.Revision = 0
	r.Phase = ""
	r.Digest = ""
	return ftpHash(r)
}
func copyFTPRecord(r FTPRecord) FTPRecord {
	b, _ := json.Marshal(r)
	var out FTPRecord
	_ = json.Unmarshal(b, &out)
	return out
}
func copyFTPReview(r FTPReview) FTPReview { r.Record = copyFTPRecord(r.Record); return r }
func ftpOperation(s string) bool          { return s == ftpStartOperation || s == ftpStopOperation }
func stateHasFTP(s diskState) bool {
	if s.FTP != nil {
		return true
	}
	for _, j := range s.Jobs {
		if ftpOperation(j.Operation) {
			return true
		}
	}
	return false
}
func ftpLimits() webdavservice.Limits {
	return webdavservice.Limits{MaxFileBytes: 64 << 20, MaxTotalBytes: 256 << 20, MaxEntries: 1024}
}
func validateFTPState(s diskState) error {
	if !stateHasFTP(s) {
		return nil
	}
	if s.Schema < ftpFeatureSchema || s.Identity == nil || s.FTP == nil || s.FTP.Version > configurationMaxVersion || s.FTP.Services == nil || len(s.FTP.Services) > 16 {
		return fail("ftp_state_invalid")
	}
	names := map[string]bool{}
	subjects := map[string]bool{}
	resources := map[string]bool{}
	for _, r := range s.FTP.Services {
		if !namePattern.MatchString(r.Name) || names[r.Name] || r.Revision < 1 || r.Revision > s.FTP.Version || r.Phase != "ready" && r.Phase != "initializing" || !validWOLHex(r.OwnerID, 64) || !validWOLHex(r.IdentityEpoch, 64) || len(r.ResourceID) != 36 || !strings.HasPrefix(r.ResourceID, "ftp-") || !validWOLHex(r.ResourceID[4:], 32) || resources[r.ResourceID] || r.Config.ServiceID != r.ResourceID || len(r.Subjects) < 1 || len(r.Subjects) > 8 || r.Limits != ftpLimits() || !namePattern.MatchString(r.Certificate) || !validWOLHex(r.CertificateSHA256, 64) || !validWOLHex(r.LeafSHA256, 64) || !validWOLHex(r.MaterialID, 48) || r.MaterialRevision == 0 || r.MaterialRevision > configurationMaxVersion || r.Digest != ftpRecordDigest(r) {
			return fail("ftp_state_invalid")
		}
		c, e := ftpservice.ResolveConfig(r.Config)
		if e != nil || !reflect.DeepEqual(c, r.Config) {
			return fail("ftp_state_invalid")
		}
		names[r.Name] = true
		resources[r.ResourceID] = true
		users := map[string]bool{}
		for _, u := range r.Subjects {
			if !validBusinessAuthUsername(u.Username) || strings.EqualFold(u.Username, "anonymous") || users[u.Username] || len(u.SubjectID) != 39 || !strings.HasPrefix(u.SubjectID, "ftpsub-") || !validWOLHex(u.SubjectID[7:], 32) || subjects[u.SubjectID] {
				return fail("ftp_state_invalid")
			}
			users[u.Username] = true
			subjects[u.SubjectID] = true
		}
	}
	return nil
}
func ftpClosed(raw []byte, keys []string, out any) error {
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return e
	}
	return json.Unmarshal(raw, out)
}
func (v *FTPSubject) UnmarshalJSON(raw []byte) error {
	type plain FTPSubject
	return ftpClosed(raw, []string{"username", "subjectId"}, (*plain)(v))
}
func (v *FTPRecord) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("ftp_state_invalid")
	}
	limits := []string{"MaxFileBytes", "MaxTotalBytes", "MaxEntries"}
	if _, e := wolExactObject(fields["limits"], limits, limits); e != nil {
		return fail("ftp_state_invalid")
	}
	type plain FTPRecord
	return ftpClosed(raw, []string{"name", "revision", "enabled", "phase", "ownerId", "identityEpoch", "resourceId", "subjects", "limits", "config", "certificate", "certificateSHA256", "materialId", "materialRevision", "leafSHA256", "digest"}, (*plain)(v))
}
func (v *ftpDisk) UnmarshalJSON(raw []byte) error {
	type plain ftpDisk
	return ftpClosed(raw, []string{"version", "services"}, (*plain)(v))
}
func (v *FTPDraft) UnmarshalJSON(raw []byte) error {
	type plain FTPDraft
	return ftpClosed(raw, []string{"name", "version", "config", "authStageId", "certificate", "materialId"}, (*plain)(v))
}
func taggedFTPJob(raw []byte) bool {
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
			if json.Unmarshal(value, &op) == nil && ftpOperation(op) {
				return true
			}
		}
	}
	return false
}
func validFTPJob(j Job) bool {
	if !ftpOperation(j.Operation) {
		return true
	}
	if !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !validWOLHex(j.Digest, 64) || !namePattern.MatchString(j.Service) || j.Actor == "" || len(j.Actor) > 256 || j.Version > configurationMaxVersion || j.At.IsZero() || j.At.Location() != time.UTC || j.WOL != nil || j.STUN != nil || j.SessionSelection != nil || j.RestoreVersion != 0 {
		return false
	}
	switch j.Status {
	case "running", "succeeded":
		return j.Code == ""
	case "failed":
		return j.Code == "ftp_listener_unavailable"
	case "unknown":
		return j.Code == "interrupted" || j.Code == "persistence_uncertain" || j.Code == "initialization_unconfirmed"
	}
	return false
}
func decodeFTPJob(raw []byte, j *Job) error {
	keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at", "code"}
	fields, e := wolExactObject(raw, keys, keys[:9])
	if e != nil {
		return fail("ftp_receipt_invalid")
	}
	type plain Job
	var out plain
	if json.Unmarshal(raw, &out) != nil || !validFTPJob(Job(out)) {
		return fail("ftp_receipt_invalid")
	}
	_, code := fields["code"]
	if code != (out.Status == "unknown" || out.Status == "failed") {
		return fail("ftp_receipt_invalid")
	}
	*j = Job(out)
	return nil
}

// A status row embeds record fields for JSON but must not inherit the record's
// closed decoder: runtime/address belong only to this read-only projection.
func (v *FTPServiceState) UnmarshalJSON(raw []byte) error {
	keys := []string{"name", "revision", "enabled", "phase", "ownerId", "identityEpoch", "resourceId", "subjects", "limits", "config", "certificate", "certificateSHA256", "materialId", "materialRevision", "leafSHA256", "digest", "runtime"}
	fields, e := wolExactObject(raw, append(append([]string{}, keys...), "address", "occupancy"), keys)
	if e != nil {
		return e
	}
	if json.Unmarshal(fields["runtime"], &v.Runtime) != nil {
		return fail("ftp_state_invalid")
	}
	switch v.Runtime {
	case "stopped", "starting", "stopping", "listening", "failed", "restart_locked", "initialization_unknown", "revoked", "closed", "cancelled":
	default:
		return fail("ftp_state_invalid")
	}
	if value, exists := fields["address"]; exists {
		if json.Unmarshal(value, &v.Address) != nil || v.Runtime != "listening" {
			return fail("ftp_state_invalid")
		}
	} else {
		v.Address = ""
	}
	v.Occupancy = nil
	if value, exists := fields["occupancy"]; exists {
		occupancyKeys := []string{"controlConnections", "passivePortsReserved"}
		parts, err := wolExactObject(value, occupancyKeys, occupancyKeys)
		if err != nil || v.Runtime != "listening" {
			return fail("ftp_state_invalid")
		}
		var counts ftpservice.ListenerOccupancy
		if json.Unmarshal(parts["controlConnections"], &counts.ControlConnections) != nil ||
			json.Unmarshal(parts["passivePortsReserved"], &counts.PassivePortsReserved) != nil ||
			counts.ControlConnections < 0 || counts.PassivePortsReserved < 0 {
			return fail("ftp_state_invalid")
		}
		v.Occupancy = &counts
	}
	delete(fields, "runtime")
	delete(fields, "address")
	delete(fields, "occupancy")
	recordRaw, _ := json.Marshal(fields)
	if e = json.Unmarshal(recordRaw, &v.FTPRecord); e != nil {
		return e
	}
	if v.Address != "" && v.Address != v.Config.ControlListen {
		return fail("ftp_state_invalid")
	}
	if counts := v.Occupancy; counts != nil && (v.Address == "" ||
		counts.ControlConnections > v.Config.MaxSessions ||
		counts.PassivePortsReserved > v.Config.PassiveLast-v.Config.PassiveFirst+1) {
		return fail("ftp_state_invalid")
	}
	return nil
}

func ftpPrivateAuditJobs(jobs []Job) map[string]string {
	out := map[string]string{}
	for _, j := range jobs {
		if ftpOperation(j.Operation) {
			out[j.ID] = j.Actor
		}
	}
	return out
}
func ftpPrivateAuditAllowed(p Principal, a Audit, jobs map[string]string) bool {
	owner, private := jobs[a.JobID]
	if !ftpOperation(a.Action) && !private {
		return true
	}
	return private && auditFullAccess(p) && p.Actor == owner && a.Actor == owner
}

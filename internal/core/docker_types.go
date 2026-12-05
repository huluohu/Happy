package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/dockermanager"
	"strings"
	"time"
)

const dockerFeatureSchema = 33
const dockerStartOperation = "docker.start"
const dockerStopOperation = "docker.stop"

func dockerOperation(op string) bool { return op == dockerStartOperation || op == dockerStopOperation }

type DockerDraft struct {
	Operation string `json:"operation"`
	Target    string `json:"target"`
	Version   uint64 `json:"version"`
}
type DockerReview struct {
	ID              string                 `json:"id"`
	Operation       string                 `json:"operation"`
	Target          string                 `json:"target"`
	Version         uint64                 `json:"version"`
	ConfigVersion   uint64                 `json:"configVersion"`
	IdentityVersion uint64                 `json:"identityVersion"`
	Expires         time.Time              `json:"expires"`
	Before          dockermanager.Snapshot `json:"before"`
	DesiredRunning  bool                   `json:"desiredRunning"`
	StopSeconds     int                    `json:"stopSeconds"`
	Digest          string                 `json:"digest"`
}
type dockerRecord struct {
	OwnerID       string                  `json:"ownerId"`
	IdentityEpoch string                  `json:"identityEpoch"`
	PlanID        string                  `json:"planId"`
	Digest        string                  `json:"digest"`
	JobID         string                  `json:"jobId"`
	Operation     string                  `json:"operation"`
	Revision      uint64                  `json:"revision"`
	ConfigVersion uint64                  `json:"configVersion"`
	Before        dockermanager.Snapshot  `json:"before"`
	After         *dockermanager.Snapshot `json:"after,omitempty"`
}
type dockerDisk struct {
	Version uint64         `json:"version"`
	Records []dockerRecord `json:"records"`
}
type DockerReceipt struct {
	Job           Job                     `json:"job"`
	Target        string                  `json:"target"`
	ModuleVersion uint64                  `json:"moduleVersion"`
	Before        dockermanager.Snapshot  `json:"before"`
	After         *dockermanager.Snapshot `json:"after,omitempty"`
}
type DockerStatus struct {
	Available  bool                      `json:"available"`
	Version    uint64                    `json:"version"`
	Runtime    string                    `json:"runtime"`
	Blocked    bool                      `json:"blocked"`
	Descriptor *dockermanager.Descriptor `json:"descriptor,omitempty"`
	Receipts   []DockerReceipt           `json:"receipts"`
}

func dockerClosed(raw []byte, keys []string, out any) error {
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return fail("docker_state_invalid")
	}
	if json.Unmarshal(raw, out) != nil {
		return fail("docker_state_invalid")
	}
	return nil
}
func (v *DockerDraft) UnmarshalJSON(raw []byte) error {
	type plain DockerDraft
	return dockerClosed(raw, []string{"operation", "target", "version"}, (*plain)(v))
}
func (v *dockerDisk) UnmarshalJSON(raw []byte) error {
	type plain dockerDisk
	return dockerClosed(raw, []string{"version", "records"}, (*plain)(v))
}
func dockerDecodeSnapshot(raw []byte, out *dockermanager.Snapshot) error {
	return dockerClosed(raw, []string{"target", "containerId", "imageId", "securitySHA256", "binding", "stateSHA256", "running", "status", "observedAt"}, out)
}
func (v *dockerRecord) UnmarshalJSON(raw []byte) error {
	keys := []string{"ownerId", "identityEpoch", "planId", "digest", "jobId", "operation", "revision", "configVersion", "before"}
	fields, e := wolExactObject(raw, append(append([]string{}, keys...), "after"), keys)
	if e != nil {
		return fail("docker_state_invalid")
	}
	type plain dockerRecord
	var p plain
	if json.Unmarshal(raw, &p) != nil || dockerDecodeSnapshot(fields["before"], &p.Before) != nil {
		return fail("docker_state_invalid")
	}
	if a, ok := fields["after"]; ok {
		p.After = &dockermanager.Snapshot{}
		if dockerDecodeSnapshot(a, p.After) != nil {
			return fail("docker_state_invalid")
		}
	}
	*v = dockerRecord(p)
	return nil
}
func dockerSnapshotValid(v dockermanager.Snapshot) bool {
	return namePattern.MatchString(v.Target) && validWOLHex(v.ContainerID, 64) && strings.HasPrefix(v.ImageID, "sha256:") && validWOLHex(strings.TrimPrefix(v.ImageID, "sha256:"), 64) && validWOLHex(v.SecuritySHA256, 64) && validWOLHex(v.Binding, 64) && validWOLHex(v.StateSHA256, 64) && !v.ObservedAt.IsZero() && v.ObservedAt.Location() == time.UTC && v.ObservedAt.Year() >= 1 && v.ObservedAt.Year() <= 9999 && (v.Running && v.Status == "running" || !v.Running && (v.Status == "created" || v.Status == "exited"))
}
func dockerSameScope(a, b dockermanager.Snapshot) bool {
	return a.Target == b.Target && a.ContainerID == b.ContainerID && a.ImageID == b.ImageID && a.SecuritySHA256 == b.SecuritySHA256 && a.Binding == b.Binding
}
func validDockerJob(j Job) bool {
	if !strings.HasPrefix(strings.ToLower(j.Operation), "docker.") {
		return true
	}
	if !dockerOperation(j.Operation) || !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !namePattern.MatchString(j.Service) || !validWOLHex(j.Digest, 64) || !(validWOLHex(j.Actor, 64) || strings.HasPrefix(j.Actor, "actor-") && validWOLHex(strings.TrimPrefix(j.Actor, "actor-"), 24)) || j.Version > configurationMaxVersion || j.At.IsZero() || j.At.Year() < 1 || j.At.Year() > 9999 || j.At.Location() != time.UTC || j.RestoreVersion != 0 || j.WOL != nil || j.STUN != nil || j.Rclone != nil || j.SessionSelection != nil {
		return false
	}
	switch j.Status {
	case "running", "succeeded":
		return j.Code == ""
	case "failed":
		return j.Code == "docker_cancelled" || j.Code == "docker_preflight_denied"
	case "unknown":
		return j.Code == "docker_outcome_unknown" || j.Code == "interrupted" || j.Code == "persistence_uncertain"
	}
	return false
}
func taggedDockerJob(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return false
	}
	for d.More() {
		k, e := d.Token()
		if e != nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		if s, ok := k.(string); ok && strings.EqualFold(s, "operation") {
			var op string
			if json.Unmarshal(value, &op) == nil && strings.HasPrefix(strings.ToLower(op), "docker.") {
				return true
			}
		}
	}
	return false
}
func decodeDockerJob(raw []byte, j *Job) error {
	keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at", "code"}
	fields, e := wolExactObject(raw, keys, keys[:9])
	if e != nil {
		return fail("docker_receipt_invalid")
	}
	type plain Job
	var p plain
	if json.Unmarshal(raw, &p) != nil || !validDockerJob(Job(p)) || !dockerOperation(p.Operation) {
		return fail("docker_receipt_invalid")
	}
	_, code := fields["code"]
	if code != (p.Status == "failed" || p.Status == "unknown") {
		return fail("docker_receipt_invalid")
	}
	*j = Job(p)
	return nil
}
func validateDockerState(s diskState) error {
	has := s.Docker != nil
	for _, j := range s.Jobs {
		if strings.HasPrefix(strings.ToLower(j.Operation), "docker.") {
			has = true
			if !validDockerJob(j) {
				return fail("docker_state_invalid")
			}
		}
	}
	if !has {
		if s.Schema == dockerFeatureSchema {
			return fail("docker_state_invalid")
		}
		return nil
	}
	if s.Schema < dockerFeatureSchema || s.Identity == nil || s.Docker == nil || s.Docker.Version < 1 || s.Docker.Version > configurationMaxVersion || s.Docker.Records == nil || len(s.Docker.Records) < 1 || len(s.Docker.Records) > 64 || s.Docker.Version != uint64(len(s.Docker.Records)) {
		return fail("docker_state_invalid")
	}
	records := map[string]dockerRecord{}
	plans := map[string]bool{}
	for i, r := range s.Docker.Records {
		if r.Revision != uint64(i+1) || !validWOLHex(r.OwnerID, 64) || !validWOLHex(r.IdentityEpoch, 64) || !validWOLHex(r.PlanID, 48) || !validWOLHex(r.Digest, 64) || !validWOLHex(r.JobID, 48) || !dockerOperation(r.Operation) || r.Revision < 1 || r.Revision > s.Docker.Version || r.ConfigVersion > configurationMaxVersion || !dockerSnapshotValid(r.Before) || r.Before.Running == (r.Operation == dockerStartOperation) || plans[r.PlanID] {
			return fail("docker_state_invalid")
		}
		if _, ok := records[r.JobID]; ok {
			return fail("docker_state_invalid")
		}
		if r.After != nil && (!dockerSnapshotValid(*r.After) || !dockerSameScope(r.Before, *r.After) || r.After.Running != (r.Operation == dockerStartOperation)) {
			return fail("docker_state_invalid")
		}
		records[r.JobID] = r
		plans[r.PlanID] = true
	}
	seen := map[string]bool{}
	for _, j := range s.Jobs {
		if !dockerOperation(j.Operation) {
			continue
		}
		r, ok := records[j.ID]
		if !ok || seen[j.ID] || j.PlanID != r.PlanID || j.Actor != r.OwnerID || j.Digest != r.Digest || j.Operation != r.Operation || j.Service != r.Before.Target || j.Version != r.ConfigVersion || j.Status == "succeeded" && r.After == nil || j.Status == "running" && r.After != nil {
			return fail("docker_state_invalid")
		}
		seen[j.ID] = true
	}
	if len(seen) != len(records) {
		return fail("docker_state_invalid")
	}
	return nil
}
func dockerPrivateAuditJobs(jobs []Job) map[string]string {
	m := map[string]string{}
	for _, j := range jobs {
		if dockerOperation(j.Operation) {
			m[j.ID] = j.Actor
		}
	}
	return m
}
func dockerPrivateAuditAllowed(p Principal, a Audit, jobs map[string]string) bool {
	owner, private := jobs[a.JobID]
	if !dockerOperation(a.Action) && !private {
		return true
	}
	return private && auditFullAccess(p) && owner == p.Actor && a.Actor == owner
}

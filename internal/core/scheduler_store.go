package core

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
)

const scheduleMaxBytes = 2 << 20

type ScheduleSpec struct {
	Name    string         `json:"name"`
	Type    string         `json:"type"`
	Service string         `json:"service"`
	Enabled bool           `json:"enabled"`
	Timing  ScheduleTiming `json:"timing"`
	Until   string         `json:"until"`
}
type ScheduleResult struct {
	Runtime       string    `json:"runtime"`
	ConfigVersion uint64    `json:"configVersion"`
	ObservedAt    time.Time `json:"observedAt"`
}
type ScheduleRun struct {
	InstanceID string          `json:"instanceId,omitempty"`
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Service    string          `json:"service"`
	DueAt      time.Time       `json:"dueAt"`
	StartedAt  *time.Time      `json:"startedAt,omitempty"`
	FinishedAt *time.Time      `json:"finishedAt,omitempty"`
	Status     string          `json:"status"`
	Code       string          `json:"code,omitempty"`
	Result     *ScheduleResult `json:"result,omitempty"`
}
type scheduleGrant struct {
	Actor, Epoch string
	AuthVersion  uint64
}
type scheduleItem struct {
	InstanceID string        `json:"instanceId,omitempty"`
	Spec       ScheduleSpec  `json:"spec"`
	Revision   uint64        `json:"revision"`
	NextAt     *time.Time    `json:"nextAt,omitempty"`
	Condition  string        `json:"condition"`
	Code       string        `json:"code,omitempty"`
	Grant      scheduleGrant `json:"grant"`
}
type ScheduleReceipt struct {
	ID      string `json:"id"`
	PlanID  string `json:"planId"`
	Status  string `json:"status"`
	Version uint64 `json:"version"`
}
type scheduleReceiptRecord struct {
	InstanceID string                   `json:"instanceId,omitempty"`
	Removal    *scheduleRemovalEvidence `json:"removal,omitempty"`
	ScheduleReceipt
	Binding, KeyHash string
	At               time.Time
	Spec             ScheduleSpec
}
type schedulerDisk struct {
	Schema   int                     `json:"schema"`
	Version  uint64                  `json:"version"`
	Items    map[string]scheduleItem `json:"items"`
	Runs     []ScheduleRun           `json:"runs"`
	Receipts []scheduleReceiptRecord `json:"receipts"`
}
type schedulerStore struct {
	data    schedulerDisk
	file    *privateSnapshot
	blocked bool
	write   func([]byte) error
}

func openSchedulerStore(path string) *schedulerStore {
	s := &schedulerStore{data: schedulerDisk{Schema: 1, Items: map[string]scheduleItem{}, Runs: []ScheduleRun{}, Receipts: []scheduleReceiptRecord{}}}
	f, raw, e := openPrivateSnapshot(path, scheduleMaxBytes)
	if e != nil {
		s.blocked = true
		return s
	}
	s.file = f
	s.write = f.commit
	if raw != nil {
		var next schedulerDisk
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var extra any
		if d.Decode(&next) != nil || d.Decode(&extra) != io.EOF || !validSchedulerDisk(next) || !validScheduleInstanceWire(raw, next.Schema) {
			s.blocked = true
		} else {
			s.data = next
		}
	}
	return s
}
func validScheduleSpec(s ScheduleSpec) bool {
	_, e := timingLocation(s.Timing)
	_, until := time.Parse(time.RFC3339Nano, s.Until)
	return namePattern.MatchString(s.Name) && namePattern.MatchString(s.Service) && s.Type == "service_status" && e == nil && until == nil
}
func validSchedulerDisk(d schedulerDisk) bool {
	if !validScheduleInstanceReferences(d) {
		return false
	}
	if (d.Schema != 1 && d.Schema != 2 && d.Schema != 3) || d.Items == nil || len(d.Items) > 32 || len(d.Runs) > 128 || len(d.Receipts) > 64 || d.Version > 1<<60 {
		return false
	}

	for name, i := range d.Items {
		if d.Schema == 1 && (i.Spec.Timing.Mode == "cron" || i.Spec.Timing.Expression != "") {
			return false
		}
		if !validScheduleInstance(i.InstanceID, d.Schema) || i.Spec.Name != name || !validScheduleSpec(i.Spec) || i.Revision == 0 || i.Revision > d.Version || i.Grant.Actor == "" || len(i.Grant.Actor) > 256 || i.Grant.Epoch == "" || len(i.Grant.Epoch) > 128 || i.Grant.AuthVersion == 0 || !scheduleCode(i.Code) {
			return false
		}
		switch i.Condition {
		case "disabled":
			if i.Spec.Enabled || i.NextAt != nil || i.Code != "" {
				return false
			}
		case "scheduled", "running":
			if !i.Spec.Enabled || i.NextAt == nil || i.NextAt.IsZero() || i.Code != "" {
				return false
			}
		case "blocked":
			if !i.Spec.Enabled || i.NextAt != nil || i.Code == "" {
				return false
			}
		default:
			return false
		}
	}
	seen := map[string]bool{}
	for _, r := range d.Runs {
		if !validScheduleInstance(r.InstanceID, d.Schema) || len(r.ID) != 48 || seen[r.ID] || !namePattern.MatchString(r.Name) || !namePattern.MatchString(r.Service) || r.DueAt.IsZero() || !scheduleCode(r.Code) {
			return false
		}
		seen[r.ID] = true
		if r.StartedAt != nil && r.StartedAt.IsZero() || r.FinishedAt != nil && r.FinishedAt.IsZero() {
			return false
		}
		switch r.Status {
		case "running":
			if r.StartedAt == nil || r.FinishedAt != nil || r.Result != nil || r.Code != "" {
				return false
			}
		case "succeeded":
			if r.StartedAt == nil || r.FinishedAt == nil || r.Result == nil || r.Code != "" {
				return false
			}
		case "skipped":
			if r.FinishedAt == nil || r.Result != nil || (r.Code != "missed" && r.Code != "overlap" && r.Code != "capacity") {
				return false
			}
		case "cancelled":
			if r.StartedAt == nil || r.FinishedAt == nil || r.Result != nil || (r.Code != "cancelled" && r.Code != "timeout") {
				return false
			}
		case "unknown":
			if r.StartedAt == nil || r.FinishedAt == nil || r.Result != nil || r.Code != "interrupted" {
				return false
			}
		case "blocked":
			if r.FinishedAt == nil || r.Result != nil || r.Code == "" {
				return false
			}
		default:
			return false
		}
		if r.Result != nil && (!scheduleRuntime(r.Result.Runtime) || r.Result.ObservedAt.IsZero()) {
			return false
		}
	}

	for _, r := range d.Receipts {
		if d.Schema == 1 && (r.Spec.Timing.Mode == "cron" || r.Spec.Timing.Expression != "") {
			return false
		}
		if !validScheduleInstance(r.InstanceID, d.Schema) || r.Removal != nil && (d.Schema != 3 || r.Removal.Revision == 0 || r.Removal.Revision >= r.Version || r.Spec.Enabled) {
			return false
		}
		if len(r.ID) != 48 || len(r.PlanID) != 48 || r.Status != "succeeded" || r.Version > d.Version || !validScheduleSpec(r.Spec) || len(r.Binding) != 64 || len(r.KeyHash) != 64 {
			return false
		}
	}
	return true
}
func cloneSchedules(d schedulerDisk) schedulerDisk {
	b, _ := json.Marshal(d)
	var n schedulerDisk
	json.Unmarshal(b, &n)
	return n
}
func (s *schedulerStore) save(next schedulerDisk) error {
	if s.blocked {
		return fail("schedule_blocked")
	}
	if len(next.Runs) > 128 {
		for len(next.Runs) > 128 {
			index := -1
			for i, r := range next.Runs {
				if r.Status != "running" {
					index = i
					break
				}
			}
			if index < 0 {
				s.blocked = true
				return fail("schedule_storage_unknown")
			}
			next.Runs = append(next.Runs[:index], next.Runs[index+1:]...)
		}
	}
	if len(next.Receipts) > 64 {
		next.Receipts = append([]scheduleReceiptRecord{}, next.Receipts[len(next.Receipts)-64:]...)
	}
	// Schema promotion is independent of the main config schema and monotonic.
	if next.Schema < s.data.Schema {
		next.Schema = s.data.Schema
	}
	for _, item := range next.Items {
		if item.Spec.Timing.Mode == "cron" {
			if next.Schema < 2 {
				next.Schema = 2
			}
		}
	}
	for _, receipt := range next.Receipts {
		if receipt.Spec.Timing.Mode == "cron" {
			if next.Schema < 2 {
				next.Schema = 2
			}
		}
	}
	b, e := json.Marshal(next)
	if e == nil && len(b) > scheduleMaxBytes {
		e = fail("storage_limit")
	}
	if e == nil {
		e = s.write(b)
	}
	if e != nil {
		s.blocked = true
		return fail("schedule_storage_unknown")
	}
	s.data = next
	return nil
}
func (s *schedulerStore) close() {
	if s != nil {
		s.file.close()
	}
}
func scheduleCode(s string) bool {
	switch s {
	case "", "missed", "overlap", "capacity", "interrupted", "cancelled", "timeout", "grant_expired", "authorization_revoked", "service_missing", "storage_failed", "task_failed":
		return true
	}
	return false
}
func scheduleRuntime(s string) bool {
	switch s {
	case "listening", "stopped", "ready", "failed", "ddns_fixture_configured", "stun_configured", "unavailable":
		return true
	}
	return false
}

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/schedulecron"
	"io"
	"sort"
	"time"
)

type ScheduleView struct {
	InstanceID string       `json:"instanceId,omitempty"`
	Spec       ScheduleSpec `json:"spec"`
	Revision   uint64       `json:"revision"`
	NextAt     *time.Time   `json:"nextAt,omitempty"`
	Condition  string       `json:"condition"`
	Code       string       `json:"code,omitempty"`
}
type ScheduleState struct {
	Version uint64         `json:"version"`
	Status  string         `json:"status"`
	Items   []ScheduleView `json:"items"`
	Runs    []ScheduleRun  `json:"runs"`
}
type SchedulePlan struct {
	ID            string        `json:"id"`
	Version       uint64        `json:"version"`
	ConfigVersion uint64        `json:"configVersion"`
	Before        *ScheduleSpec `json:"before"`
	After         ScheduleSpec  `json:"after"`
	Expires       time.Time     `json:"expires"`
	NextAt        *time.Time    `json:"nextAt,omitempty"`
	EstimatedRuns []time.Time   `json:"estimatedRuns,omitempty"`
	identity      Plan
}

func (g *Gateway) scheduleOwnerLocked(p Principal) error {
	if e := g.accessLogOwnerLocked(p, true); e != nil {
		return e
	}
	if g.state.Identity == nil {
		return fail("schedule_identity_required")
	}
	return nil
}
func (g *Gateway) ReadSchedules(p Principal) (ScheduleState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return ScheduleState{}, e
	}
	s := g.scheduler.store
	state := ScheduleState{Version: s.data.Version, Status: "ready", Items: []ScheduleView{}, Runs: []ScheduleRun{}}
	if s.blocked {
		state.Status = "blocked"
	}
	for _, i := range s.data.Items {
		if auditAccess(p, i.Spec.Service) {
			state.Items = append(state.Items, ScheduleView{Spec: i.Spec, Revision: i.Revision, NextAt: i.NextAt, Condition: i.Condition, Code: i.Code, InstanceID: i.InstanceID})
		}
	}
	sort.Slice(state.Items, func(i, j int) bool { return state.Items[i].Spec.Name < state.Items[j].Spec.Name })
	for _, r := range s.data.Runs {
		if auditAccess(p, r.Service) {
			state.Runs = append(state.Runs, r)
		}
	}
	// Snapshot detaches every pointer from the private mutable worker state.
	b, _ := json.Marshal(state)
	json.Unmarshal(b, &state)
	return state, nil
}
func (g *Gateway) validateScheduleLocked(spec ScheduleSpec, now func() time.Time) (ScheduleSpec, error) {
	if !validScheduleSpec(spec) {
		return spec, fail("invalid_schedule")
	}
	if spec.Timing.Mode == "cron" {
		expr, _ := schedulecron.Parse(spec.Timing.Expression)
		spec.Timing.Expression = expr.String()
	}
	until, _ := time.Parse(time.RFC3339Nano, spec.Until)
	until = until.UTC()
	spec.Until = until.Format(time.RFC3339Nano)
	if until.After(now().Add(7*24*time.Hour)) || spec.Enabled && !now().Before(until) {
		return spec, fail("invalid_schedule")
	}
	found := false
	for _, s := range g.state.Services {
		if s.Name == spec.Service {
			found = true
			break
		}
	}
	if !found {
		return spec, fail("schedule_service_missing")
	}
	if spec.Enabled {
		next, e := nextSchedule(spec.Timing, now())
		if e != nil || !next.Before(until) {
			return spec, fail("invalid_schedule")
		}
	}
	return spec, nil
}
func (g *Gateway) PreviewSchedule(p Principal, version uint64, spec ScheduleSpec) (SchedulePlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.previewScheduleLocked(p, version, spec)
}
func (g *Gateway) previewScheduleLocked(p Principal, version uint64, spec ScheduleSpec) (SchedulePlan, error) {
	if e := g.scheduleOwnerLocked(p); e != nil {
		return SchedulePlan{}, e
	}
	var e error
	anchor := g.now()
	spec, e = g.validateScheduleLocked(spec, func() time.Time { return anchor })
	if e != nil {
		return SchedulePlan{}, e
	}
	s := g.scheduler
	if s.store.blocked {
		return SchedulePlan{}, fail("schedule_blocked")
	}
	if version != s.store.data.Version {
		return SchedulePlan{}, fail("config_conflict")
	}
	g.pruneScheduleReviewsLocked()
	if len(s.plans)+len(s.removalPlans) >= 64 {
		return SchedulePlan{}, fail("schedule_busy")
	}
	old, exists := s.store.data.Items[spec.Name]
	if !exists && len(s.store.data.Items) >= 32 {
		return SchedulePlan{}, fail("schedule_busy")
	}
	bound := Plan{Actor: p.Actor, Session: p.Session, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version()}
	plan := SchedulePlan{ID: NewID(), Version: version, ConfigVersion: g.state.Version, After: spec, Expires: g.now().Add(2 * time.Minute), identity: bound}
	if exists {
		before := old.Spec
		plan.Before = &before
	}
	var estimates []time.Time
	if spec.Enabled {
		until, _ := time.Parse(time.RFC3339Nano, spec.Until)
		cursor := anchor
		for len(estimates) < 3 {
			next, err := nextSchedule(spec.Timing, cursor)
			if err != nil || !next.After(cursor) || !next.Before(until) {
				break
			}
			estimates = append(estimates, next)
			cursor = next
		}
		if len(estimates) > 0 {
			first := estimates[0]
			plan.NextAt = &first
		}
	}
	s.plans[plan.ID] = plan
	// Only the response sees the advisory projection. The bound plan and
	// execution timing remain independent of the estimate.
	plan.EstimatedRuns = estimates
	return plan, nil
}
func (g *Gateway) CancelSchedule(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.scheduleOwnerLocked(p); e != nil {
		return e
	}
	plan, ok := g.scheduler.plans[id]
	if !ok {
		return fail("plan_missing")
	}
	if !g.planIdentityMatchesLocked(p, plan.identity) {
		return fail("approval_binding")
	}
	delete(g.scheduler.plans, id)
	return nil
}
func scheduleBinding(p Principal) string {
	b, _ := json.Marshal(struct {
		Purpose, Actor, Epoch string
		Auth                  uint64
	}{"schedule-receipt-v1", p.Actor, p.IdentityEpoch, p.AuthVersion})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func (g *Gateway) scheduleReceiptLocked(p Principal, id, key string) (ScheduleReceipt, error) {
	if len(id) != 48 || len(key) < 3 || len(key) > 128 {
		return ScheduleReceipt{}, fail("invalid_key")
	}
	binding, hash := scheduleBinding(p), accessKey(key)
	if g.scheduleUnknownConflictLocked(binding, id, hash, false) {
		return ScheduleReceipt{}, fail("invalid_key")
	}
	if r, ok := g.scheduler.unknown[binding+":"+id+":"+hash]; ok {
		return r, nil
	}
	for _, r := range g.scheduler.store.data.Receipts {
		if r.Binding == binding && r.KeyHash == hash {
			if r.PlanID != id || r.Removal != nil {
				return ScheduleReceipt{}, fail("invalid_key")
			}
			return r.ScheduleReceipt, nil
		}
	}
	return ScheduleReceipt{}, fail("schedule_receipt_missing")
}
func (g *Gateway) ScheduleReceipt(p Principal, id, key string) (ScheduleReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.scheduleOwnerLocked(p); e != nil {
		return ScheduleReceipt{}, e
	}
	return g.scheduleReceiptLocked(p, id, key)
}
func (g *Gateway) ExecuteSchedule(p Principal, id, key string) (ScheduleReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.scheduleOwnerLocked(p); e != nil {
		return ScheduleReceipt{}, e
	}
	if r, e := g.scheduleReceiptLocked(p, id, key); e == nil {
		return r, nil
	} else if e.Error() != "schedule_receipt_missing" {
		return ScheduleReceipt{}, e
	}
	s := g.scheduler
	if s.store.blocked {
		return ScheduleReceipt{}, fail("schedule_blocked")
	}
	plan, ok := s.plans[id]
	if !ok {
		return ScheduleReceipt{}, fail("plan_missing")
	}
	if !g.planIdentityMatchesLocked(p, plan.identity) {
		return ScheduleReceipt{}, fail("approval_binding")
	}
	if !g.now().Before(plan.Expires) {
		return ScheduleReceipt{}, fail("plan_expired")
	}
	if plan.ConfigVersion != g.state.Version || plan.Version != s.store.data.Version {
		return ScheduleReceipt{}, fail("config_conflict")
	}
	if s.store.data.Version >= 1<<60 {
		return ScheduleReceipt{}, fail("schedule_capacity")
	}
	spec, e := g.validateScheduleLocked(plan.After, g.now)
	if e != nil {
		return ScheduleReceipt{}, e
	}
	next := cloneSchedules(s.store.data)
	next.Version++
	receipt := ScheduleReceipt{NewID(), id, "succeeded", next.Version}
	item := scheduleItem{Spec: spec, Revision: next.Version, Condition: "disabled", Grant: scheduleGrant{p.Actor, p.IdentityEpoch, p.AuthVersion}}
	if old, exists := next.Items[spec.Name]; exists {
		item.InstanceID = old.InstanceID
	} else if next.Schema == 3 {
		item.InstanceID = NewID()
	}
	if spec.Enabled {
		due, _ := nextSchedule(spec.Timing, g.now())
		item.NextAt = &due
		item.Condition = "scheduled"
	}
	next.Items[spec.Name] = item
	record := scheduleReceiptRecord{ScheduleReceipt: receipt, Binding: scheduleBinding(p), KeyHash: accessKey(key), At: g.now().UTC(), Spec: spec, InstanceID: item.InstanceID}
	next.Receipts = append(next.Receipts, record)
	e = s.store.save(next)
	delete(s.plans, id)
	if active, ok := s.active[spec.Name]; ok {
		active.cancel()
	}
	if e != nil {
		receipt.Status = "unknown"
		s.unknown[record.Binding+":"+id+":"+record.KeyHash] = receipt
		s.cancelAll()
		return receipt, nil
	}
	return receipt, nil
}

// PreviewScheduleJSON preserves owner-authorization precedence while applying
// stricter HTTP-only shape rules. Legacy persisted timing is not reinterpreted.
func (g *Gateway) PreviewScheduleJSON(p Principal, version uint64, raw json.RawMessage) (SchedulePlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.scheduleOwnerLocked(p); err != nil {
		return SchedulePlan{}, err
	}
	var spec ScheduleSpec
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&spec) != nil || d.Decode(&extra) != io.EOF {
		return SchedulePlan{}, fail("invalid_input")
	}
	object, ok := strictScheduleObject(raw)
	if !ok {
		return SchedulePlan{}, fail("invalid_input")
	}
	specKeys := map[string]bool{"name": true, "type": true, "service": true, "enabled": true, "timing": true, "until": true}
	for key := range object {
		if !specKeys[key] {
			return SchedulePlan{}, fail("invalid_input")
		}
	}
	timing, ok := strictScheduleObject(object["timing"])
	if !ok {
		return SchedulePlan{}, fail("invalid_input")
	}
	for _, value := range timing {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return SchedulePlan{}, fail("invalid_input")
		}
	}
	allowed := map[string]bool{"mode": true, "zone": true}
	switch spec.Timing.Mode {
	case "interval":
		allowed["everySeconds"] = true
	case "daily":
		allowed["at"] = true
	case "cron":
		allowed["expression"] = true
	default:
		return SchedulePlan{}, fail("invalid_schedule")
	}
	for key, value := range timing {
		if !allowed[key] || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return SchedulePlan{}, fail("invalid_input")
		}
	}
	return g.previewScheduleLocked(p, version, spec)
}

// Decode each member exactly once: encoding/json's struct merge and case-folding
// must not give HTTP shape validation a different object from the approved DTO.
func strictScheduleObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	result := map[string]json.RawMessage{}
	for d.More() {
		token, err = d.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, exists := result[key]; exists {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		result[key] = value
	}
	if token, err = d.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, false
	}
	return result, true
}

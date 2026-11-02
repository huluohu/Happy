package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

type ScheduleView struct {
	Spec      ScheduleSpec `json:"spec"`
	Revision  uint64       `json:"revision"`
	NextAt    *time.Time   `json:"nextAt,omitempty"`
	Condition string       `json:"condition"`
	Code      string       `json:"code,omitempty"`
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
			state.Items = append(state.Items, ScheduleView{i.Spec, i.Revision, i.NextAt, i.Condition, i.Code})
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
func (g *Gateway) validateScheduleLocked(spec ScheduleSpec) (ScheduleSpec, error) {
	if !validScheduleSpec(spec) {
		return spec, fail("invalid_schedule")
	}
	until, _ := time.Parse(time.RFC3339Nano, spec.Until)
	until = until.UTC()
	spec.Until = until.Format(time.RFC3339Nano)
	if until.After(g.now().Add(7*24*time.Hour)) || spec.Enabled && !g.now().Before(until) {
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
		next, e := nextSchedule(spec.Timing, g.now())
		if e != nil || !next.Before(until) {
			return spec, fail("invalid_schedule")
		}
	}
	return spec, nil
}
func (g *Gateway) PreviewSchedule(p Principal, version uint64, spec ScheduleSpec) (SchedulePlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.scheduleOwnerLocked(p); e != nil {
		return SchedulePlan{}, e
	}
	var e error
	spec, e = g.validateScheduleLocked(spec)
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
	for id, plan := range s.plans {
		if !g.now().Before(plan.Expires) {
			delete(s.plans, id)
		}
	}
	if len(s.plans) >= 64 {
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
	if spec.Enabled {
		next, _ := nextSchedule(spec.Timing, g.now())
		plan.NextAt = &next
	}
	s.plans[plan.ID] = plan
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
	if r, ok := g.scheduler.unknown[binding+":"+id+":"+hash]; ok {
		return r, nil
	}
	for _, r := range g.scheduler.store.data.Receipts {
		if r.Binding == binding && r.KeyHash == hash {
			if r.PlanID != id {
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
	spec, e := g.validateScheduleLocked(plan.After)
	if e != nil {
		return ScheduleReceipt{}, e
	}
	next := cloneSchedules(s.store.data)
	next.Version++
	receipt := ScheduleReceipt{NewID(), id, "succeeded", next.Version}
	item := scheduleItem{Spec: spec, Revision: next.Version, Condition: "disabled", Grant: scheduleGrant{p.Actor, p.IdentityEpoch, p.AuthVersion}}
	if spec.Enabled {
		due, _ := nextSchedule(spec.Timing, g.now())
		item.NextAt = &due
		item.Condition = "scheduled"
	}
	next.Items[spec.Name] = item
	record := scheduleReceiptRecord{receipt, scheduleBinding(p), accessKey(key), g.now().UTC(), spec}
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

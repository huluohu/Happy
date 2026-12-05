package core

import (
	"encoding/hex"
	"strings"
	"time"
)

type ScheduleRemovalRequest struct {
	Version    uint64  `json:"version"`
	Name       string  `json:"name"`
	Revision   uint64  `json:"revision"`
	InstanceID *string `json:"instanceId"`
}
type ScheduleRemovalPlan struct {
	ID            string       `json:"id"`
	Operation     string       `json:"operation"`
	Version       uint64       `json:"version"`
	ConfigVersion uint64       `json:"configVersion"`
	Before        ScheduleSpec `json:"before"`
	InstanceID    *string      `json:"instanceId"`
	Revision      uint64       `json:"revision"`
	Expires       time.Time    `json:"expires"`
	identity      Plan
}
type ScheduleRemovalReceipt struct {
	ID         string  `json:"id"`
	PlanID     string  `json:"planId"`
	Operation  string  `json:"operation"`
	Name       string  `json:"name"`
	InstanceID *string `json:"instanceId"`
	Revision   uint64  `json:"revision"`
	Status     string  `json:"status"`
	Version    uint64  `json:"version"`
}

func (g *Gateway) CheckScheduleOwner(p Principal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.scheduleOwnerLocked(p)
}

type scheduleRemovalEvidence struct {
	Revision uint64 `json:"revision"`
}

func validScheduleInstance(id string, schema int) bool {
	if id == "" {
		return true
	}
	if schema != 3 || len(id) != 48 || strings.ToLower(id) != id {
		return false
	}
	_, e := hex.DecodeString(id)
	return e == nil
}
func scheduleInstancePointer(id string) *string {
	if id == "" {
		return nil
	}
	v := id
	return &v
}
func scheduleInstanceValue(id *string) string {
	if id == nil {
		return ""
	}
	return *id
}
func copyRemovalPlan(plan ScheduleRemovalPlan) ScheduleRemovalPlan {
	plan.InstanceID = scheduleInstancePointer(scheduleInstanceValue(plan.InstanceID))
	return plan
}
func copyRemovalReceipt(r ScheduleRemovalReceipt) ScheduleRemovalReceipt {
	r.InstanceID = scheduleInstancePointer(scheduleInstanceValue(r.InstanceID))
	return r
}
func (g *Gateway) pruneScheduleReviewsLocked() {
	s := g.scheduler
	for id, p := range s.plans {
		if !g.now().Before(p.Expires) {
			delete(s.plans, id)
		}
	}
	for id, p := range s.removalPlans {
		if !g.now().Before(p.Expires) {
			delete(s.removalPlans, id)
		}
	}
}

// Unknown writes fence the store. Both typed APIs still share the same key space.
func (g *Gateway) scheduleUnknownConflictLocked(binding, id, hash string, removal bool) bool {
	prefix, suffix := binding+":", ":"+hash
	for key := range g.scheduler.unknown {
		if strings.HasPrefix(key, prefix) && strings.HasSuffix(key, suffix) && (removal || key != prefix+id+suffix) {
			return true
		}
	}
	for key := range g.scheduler.removalUnknown {
		if strings.HasPrefix(key, prefix) && strings.HasSuffix(key, suffix) && (!removal || key != prefix+id+suffix) {
			return true
		}
	}
	return false
}
func (g *Gateway) removableScheduleLocked(request ScheduleRemovalRequest) (scheduleItem, error) {
	s := g.scheduler
	if s.store.blocked {
		return scheduleItem{}, fail("schedule_blocked")
	}
	if !namePattern.MatchString(request.Name) || request.Revision == 0 || request.InstanceID != nil && (*request.InstanceID == "" || !validScheduleInstance(*request.InstanceID, 3)) {
		return scheduleItem{}, fail("invalid_input")
	}
	item, ok := s.store.data.Items[request.Name]
	if !ok {
		return scheduleItem{}, fail("schedule_missing")
	}
	if request.Version != s.store.data.Version || request.Revision != item.Revision || scheduleInstanceValue(request.InstanceID) != item.InstanceID {
		return scheduleItem{}, fail("config_conflict")
	}
	if item.Spec.Enabled || item.Condition != "disabled" || item.NextAt != nil {
		return scheduleItem{}, fail("schedule_not_removable")
	}
	if _, ok := s.active[request.Name]; ok {
		return scheduleItem{}, fail("schedule_not_removable")
	}
	for _, r := range s.store.data.Runs {
		if r.Name == request.Name && r.InstanceID == item.InstanceID && (r.Status == "running" || r.Status == "unknown") {
			return scheduleItem{}, fail("schedule_not_removable")
		}
	}
	if s.store.data.Version >= 1<<60 {
		return scheduleItem{}, fail("schedule_capacity")
	}
	return item, nil
}
func (g *Gateway) PreviewScheduleRemoval(p Principal, request ScheduleRemovalRequest) (ScheduleRemovalPlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.scheduleOwnerLocked(p); e != nil {
		return ScheduleRemovalPlan{}, e
	}
	item, e := g.removableScheduleLocked(request)
	if e != nil {
		return ScheduleRemovalPlan{}, e
	}
	g.pruneScheduleReviewsLocked()
	s := g.scheduler
	if len(s.plans)+len(s.removalPlans) >= 64 {
		return ScheduleRemovalPlan{}, fail("schedule_busy")
	}
	plan := ScheduleRemovalPlan{ID: NewID(), Operation: "remove", Version: request.Version, ConfigVersion: g.state.Version, Before: item.Spec, InstanceID: scheduleInstancePointer(item.InstanceID), Revision: item.Revision, Expires: g.now().Add(2 * time.Minute), identity: Plan{Actor: p.Actor, Session: p.Session, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: g.state.Identity.Version()}}
	s.removalPlans[plan.ID] = plan
	return copyRemovalPlan(plan), nil
}
func removalReceiptFromRecord(r scheduleReceiptRecord) ScheduleRemovalReceipt {
	return ScheduleRemovalReceipt{ID: r.ID, PlanID: r.PlanID, Operation: "remove", Name: r.Spec.Name, InstanceID: scheduleInstancePointer(r.InstanceID), Revision: r.Removal.Revision, Status: r.Status, Version: r.Version}
}
func (g *Gateway) removalReceiptLocked(p Principal, id, key string) (ScheduleRemovalReceipt, error) {
	if len(id) != 48 || len(key) < 3 || len(key) > 128 {
		return ScheduleRemovalReceipt{}, fail("invalid_key")
	}
	binding, hash := scheduleBinding(p), accessKey(key)
	if g.scheduleUnknownConflictLocked(binding, id, hash, true) {
		return ScheduleRemovalReceipt{}, fail("invalid_key")
	}
	if r, ok := g.scheduler.removalUnknown[binding+":"+id+":"+hash]; ok {
		return copyRemovalReceipt(r), nil
	}
	for _, r := range g.scheduler.store.data.Receipts {
		if r.Binding == binding && r.KeyHash == hash {
			if r.PlanID != id || r.Removal == nil {
				return ScheduleRemovalReceipt{}, fail("invalid_key")
			}
			return removalReceiptFromRecord(r), nil
		}
	}
	return ScheduleRemovalReceipt{}, fail("schedule_receipt_missing")
}
func (g *Gateway) ScheduleRemovalReceipt(p Principal, id, key string) (ScheduleRemovalReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.scheduleOwnerLocked(p); e != nil {
		return ScheduleRemovalReceipt{}, e
	}
	return g.removalReceiptLocked(p, id, key)
}
func (g *Gateway) CancelScheduleRemoval(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.scheduleOwnerLocked(p); e != nil {
		return e
	}
	plan, ok := g.scheduler.removalPlans[id]
	if !ok {
		return fail("plan_missing")
	}
	if !g.planIdentityMatchesLocked(p, plan.identity) {
		return fail("approval_binding")
	}
	delete(g.scheduler.removalPlans, id)
	return nil
}
func (g *Gateway) ExecuteScheduleRemoval(p Principal, id, key string) (ScheduleRemovalReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.scheduleOwnerLocked(p); e != nil {
		return ScheduleRemovalReceipt{}, e
	}
	if r, e := g.removalReceiptLocked(p, id, key); e == nil {
		return r, nil
	} else if e.Error() != "schedule_receipt_missing" {
		return ScheduleRemovalReceipt{}, e
	}
	s := g.scheduler
	if s.store.blocked {
		return ScheduleRemovalReceipt{}, fail("schedule_blocked")
	}
	plan, ok := s.removalPlans[id]
	if !ok {
		return ScheduleRemovalReceipt{}, fail("plan_missing")
	}
	if !g.planIdentityMatchesLocked(p, plan.identity) {
		return ScheduleRemovalReceipt{}, fail("approval_binding")
	}
	if !g.now().Before(plan.Expires) {
		return ScheduleRemovalReceipt{}, fail("plan_expired")
	}
	if plan.ConfigVersion != g.state.Version {
		return ScheduleRemovalReceipt{}, fail("config_conflict")
	}
	item, e := g.removableScheduleLocked(ScheduleRemovalRequest{Version: plan.Version, Name: plan.Before.Name, Revision: plan.Revision, InstanceID: plan.InstanceID})
	if e != nil {
		return ScheduleRemovalReceipt{}, e
	}
	next := cloneSchedules(s.store.data)
	next.Version++
	next.Schema = 3
	delete(next.Items, item.Spec.Name)
	record := scheduleReceiptRecord{ScheduleReceipt: ScheduleReceipt{ID: NewID(), PlanID: id, Status: "succeeded", Version: next.Version}, Binding: scheduleBinding(p), KeyHash: accessKey(key), At: g.now().UTC(), Spec: item.Spec, InstanceID: item.InstanceID, Removal: &scheduleRemovalEvidence{Revision: item.Revision}}
	next.Receipts = append(next.Receipts, record)
	e = s.store.save(next)
	delete(s.removalPlans, id)
	receipt := removalReceiptFromRecord(record)
	if e != nil {
		receipt.Status = "unknown"
		s.removalUnknown[record.Binding+":"+id+":"+record.KeyHash] = receipt
		s.cancelAll()
	}
	return copyRemovalReceipt(receipt), nil
}

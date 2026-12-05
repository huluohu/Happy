package core

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

type scheduleActive struct {
	id       string
	revision uint64
	cancel   context.CancelFunc
}
type scheduleAdmission struct {
	name, instance string
	revision       uint64
}
type scheduler struct {
	store          *schedulerStore
	plans          map[string]SchedulePlan
	removalPlans   map[string]ScheduleRemovalPlan
	removalUnknown map[string]ScheduleRemovalReceipt
	unknown        map[string]ScheduleReceipt
	active         map[string]scheduleActive
	// Oldest to newest, one entry per current item (at most 32). This exact
	// revision ledger is process-local under Gateway.mu; run rows do not record
	// revisions and cannot accurately reconstruct admissions after restart.
	lastAdmissions []scheduleAdmission
	stop           chan struct{}
	done           chan struct{}
	started        bool
	once           sync.Once
	runs           sync.WaitGroup
	// Fixed production implementation; package tests can model a slow/cancelled
	// built-in without adding any product handler, API task type or shell runner.
	runner func(context.Context, string) (*ScheduleResult, error)
}

func newScheduler(path string) *scheduler {
	return &scheduler{store: openSchedulerStore(path), plans: map[string]SchedulePlan{}, removalPlans: map[string]ScheduleRemovalPlan{}, removalUnknown: map[string]ScheduleRemovalReceipt{}, unknown: map[string]ScheduleReceipt{}, active: map[string]scheduleActive{}, stop: make(chan struct{}), done: make(chan struct{})}
}
func (s *scheduler) cancelAll() {
	for _, a := range s.active {
		a.cancel()
	}
}
func (g *Gateway) startScheduler() {
	g.scheduleTick(g.now().UTC(), true)
	s := g.scheduler
	s.started = true
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-ticker.C:
				g.scheduleTick(time.Time{}, false)
			}
		}
	}()
}
func (s *scheduler) stopLocked() { s.once.Do(func() { close(s.stop) }); s.cancelAll() }
func (s *scheduler) waitClose() {
	if s.started {
		<-s.done
	}
	s.runs.Wait()
	s.store.close()
}
func (g *Gateway) scheduleGrantCode(item scheduleItem, now time.Time) string {
	until, e := time.Parse(time.RFC3339Nano, item.Spec.Until)
	if e != nil || !now.Before(until) {
		return "grant_expired"
	}
	if g.state.WriteBlocked || g.state.Identity == nil || g.state.Identity.Epoch() != item.Grant.Epoch {
		return "authorization_revoked"
	}
	a, e := g.state.Identity.Resolve(item.Grant.Actor, item.Grant.AuthVersion)
	if e != nil || a.Role != "owner" || a.Scoped {
		return "authorization_revoked"
	}
	for _, s := range g.state.Services {
		if s.Name == item.Spec.Service {
			return ""
		}
	}
	return "service_missing"
}
func (s *scheduler) admissionOrder(items map[string]scheduleItem, now time.Time) []string {
	s.lastAdmissions = slices.DeleteFunc(s.lastAdmissions, func(a scheduleAdmission) bool {
		item, ok := items[a.name]
		return !ok || item.InstanceID != a.instance || item.Revision != a.revision
	})
	names := make([]string, 0, len(items))
	dueCount := 0
	for name, item := range items {
		if !item.Spec.Enabled || item.NextAt == nil {
			continue
		}
		names = append(names, name)
		if !now.Before(*item.NextAt) {
			dueCount++
		}
	}
	if dueCount == 0 {
		return names // Grant checks still run for future enabled tasks.
	}
	ranks := make(map[string]int, len(s.lastAdmissions))
	for i, a := range s.lastAdmissions {
		ranks[a.name] = i + 1 // Missing means this exact revision has never been admitted.
	}
	slices.SortFunc(names, func(a, b string) int {
		if n := items[a].NextAt.Compare(*items[b].NextAt); n != 0 {
			return n
		}
		if n := cmp.Compare(ranks[a], ranks[b]); n != 0 {
			return n
		}
		return cmp.Compare(a, b)
	})
	return names
}

func (s *scheduler) noteAdmission(item scheduleItem) {
	name := item.Spec.Name
	s.lastAdmissions = slices.DeleteFunc(s.lastAdmissions, func(a scheduleAdmission) bool {
		return a.name == name
	})
	s.lastAdmissions = append(s.lastAdmissions, scheduleAdmission{name, item.InstanceID, item.Revision})
}

func (g *Gateway) scheduleTick(now time.Time, startup bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.IsZero() {
		now = g.now().UTC()
	}
	s := g.scheduler
	if g.closed || s == nil || s.store.blocked {
		return
	}
	next := cloneSchedules(s.store.data)
	changed := false
	if startup {
		for i := range next.Runs {
			if next.Runs[i].Status == "running" {
				next.Runs[i].Status = "unknown"
				next.Runs[i].Code = "interrupted"
				next.Runs[i].FinishedAt = &now
				changed = true
			}
		}
	}
	type dispatch struct {
		item scheduleItem
		run  ScheduleRun
	}
	pending := []dispatch{}
	for _, name := range s.admissionOrder(next.Items, now) {
		item := next.Items[name]
		if startup && item.Condition == "running" {
			item.Condition = "scheduled"
			next.Items[name] = item
			changed = true
		}
		code := g.scheduleGrantCode(item, now)
		if code != "" {
			item.Condition = "blocked"
			item.Code = code
			item.NextAt = nil
			next.Items[name] = item
			next.Runs = append(next.Runs, ScheduleRun{ID: NewID(), InstanceID: item.InstanceID, Name: name, Service: item.Spec.Service, DueAt: now, FinishedAt: &now, Status: "blocked", Code: code})
			changed = true
			continue
		}
		due := *item.NextAt
		if now.Before(due) {
			continue
		}
		nextDue, _, e := advanceSchedule(item.Spec.Timing, due, now)
		if e != nil {
			item.Condition = "blocked"
			item.Code = "task_failed"
			item.NextAt = nil
			next.Items[name] = item
			changed = true
			continue
		}
		item.NextAt = &nextDue
		run := ScheduleRun{ID: NewID(), InstanceID: item.InstanceID, Name: name, Service: item.Spec.Service, DueAt: due, Status: "running", StartedAt: &now}
		switch {
		case startup || now.Sub(due) > 5*time.Second:
			run.Status = "skipped"
			run.Code = "missed"
		case s.active[name].id != "":
			run.Status = "skipped"
			run.Code = "overlap"
		case len(s.active)+len(pending) >= 4:
			run.Status = "skipped"
			run.Code = "capacity"
		}
		if run.Status == "running" {
			item.Condition = "running"
			pending = append(pending, dispatch{item, run})
		} else {
			run.FinishedAt = &now
			if s.active[name].id != "" {
				item.Condition = "running"
			} else {
				item.Condition = "scheduled"
			}
		}
		next.Items[name] = item
		next.Runs = append(next.Runs, run)
		changed = true
	}
	if !changed {
		return
	}
	if e := s.store.save(next); e != nil {
		s.cancelAll()
		return
	}
	for _, d := range pending {
		s.noteAdmission(d.item) // The existing durable running intent has committed.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s.active[d.item.Spec.Name] = scheduleActive{d.run.ID, d.item.Revision, cancel}
		s.runs.Add(1)
		go g.runSchedule(ctx, d.item, d.run)
	}
}
func (g *Gateway) scheduleRead(ctx context.Context, item scheduleItem) (*ScheduleResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if g.closed {
		return nil, context.Canceled
	}
	current, ok := g.scheduler.store.data.Items[item.Spec.Name]
	if !ok || current.Revision != item.Revision || !current.Spec.Enabled || g.scheduler.store.blocked || g.scheduleGrantCode(current, g.now()) != "" {
		return nil, fail("schedule_grant_invalid")
	}
	g.refreshRuntimeLocked()
	value := g.runtime[item.Spec.Service]
	if !scheduleRuntime(value) {
		value = "unavailable"
	}
	return &ScheduleResult{value, g.state.Version, g.now().UTC()}, nil
}
func (g *Gateway) runSchedule(ctx context.Context, item scheduleItem, run ScheduleRun) {
	s := g.scheduler
	defer s.runs.Done()
	g.mu.Lock()
	runner := s.runner
	g.mu.Unlock()
	var result *ScheduleResult
	var err error
	if runner == nil {
		result, err = g.scheduleRead(ctx, item)
	} else {
		result, err = runner(ctx, item.Spec.Service)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	active, owned := s.active[item.Spec.Name]
	if !owned || active.id != run.ID {
		return
	}
	delete(s.active, item.Spec.Name)
	defer active.cancel()
	if s.store.blocked {
		return
	}
	now := g.now().UTC()
	next := cloneSchedules(s.store.data)
	current, exists := next.Items[item.Spec.Name]
	status, code := "succeeded", ""
	switch {
	case g.closed || !exists || current.Revision != item.Revision || !current.Spec.Enabled:
		status, code = "cancelled", "cancelled"
	case g.scheduleGrantCode(current, now) != "":
		status, code = "blocked", g.scheduleGrantCode(current, now)
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		status, code = "cancelled", "timeout"
	case ctx.Err() != nil || errors.Is(err, context.Canceled):
		status, code = "cancelled", "cancelled"
	case err != nil || result == nil || !scheduleRuntime(result.Runtime):
		status, code = "blocked", "task_failed"
	}
	for i := range next.Runs {
		if next.Runs[i].ID == run.ID {
			r := &next.Runs[i]
			r.Status = status
			r.Code = code
			r.FinishedAt = &now
			if status == "succeeded" {
				r.Result = result
			}
			break
		}
	}
	if exists && current.Revision == item.Revision && current.Spec.Enabled {
		if status == "blocked" {
			current.Condition = "blocked"
			current.Code = code
			current.NextAt = nil
		} else {
			current.Condition = "scheduled"
		}
		next.Items[item.Spec.Name] = current
	}
	if e := s.store.save(next); e != nil {
		s.cancelAll()
	}
}

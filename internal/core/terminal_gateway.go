package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"happy.local/happy/internal/terminalmanager"
	"sync"
	"time"
)

type terminalPlan struct {
	review    TerminalReview
	principal Principal
}
type terminalRun struct {
	principal   Principal
	session     *terminalmanager.Session
	cancel      context.CancelFunc
	closed      bool
	attached    bool
	attachBy    time.Time
	endRecorded bool
}
type terminalTicket struct {
	session   string
	principal Principal
	expires   time.Time
}
type terminalController struct {
	manager *terminalmanager.Manager
	plans   map[string]terminalPlan
	runs    map[string]*terminalRun
	tickets map[[32]byte]terminalTicket
	cancel  context.CancelFunc
	workers sync.WaitGroup
}

func (g *Gateway) ConfigureTerminal(m *terminalmanager.Manager) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.terminal != nil || m == nil {
		return fail("terminal_unavailable")
	}
	profiles := m.Profiles()
	if len(profiles) == 0 {
		return fail("terminal_unavailable")
	}
	for _, p := range profiles {
		if !namePattern.MatchString(p.Name) || !validWOLHex(p.ProgramSHA256, 64) || !validWOLHex(p.Binding, 64) {
			return fail("terminal_invalid")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &terminalController{m, map[string]terminalPlan{}, map[string]*terminalRun{}, map[[32]byte]terminalTicket{}, cancel, sync.WaitGroup{}}
	g.terminal = c
	c.workers.Add(1)
	go func() {
		defer c.workers.Done()
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				g.mu.Lock()
				g.refreshTerminalLocked()
				g.finishTerminalEndsLocked()
				g.mu.Unlock()
			}
		}
	}()
	return nil
}
func (g *Gateway) terminalOwnerLocked(p Principal, write bool) error {
	if e := g.authorizeLocked(p, write); e != nil {
		return e
	}
	if g.state.Identity == nil || !auditFullAccess(p) || !g.liveAuthorityLocked(p) || !p.authority.issued {
		return fail("forbidden")
	}
	return nil
}
func (g *Gateway) terminalVersionLocked() uint64 {
	if g.state.Terminal == nil {
		return 0
	}
	return g.state.Terminal.Version
}
func (g *Gateway) terminalRecordLocked(id string) (terminalRecord, bool) {
	if g.state.Terminal != nil {
		for _, r := range g.state.Terminal.Records {
			if r.ID == id {
				return r, true
			}
		}
	}
	return terminalRecord{}, false
}
func (g *Gateway) refreshTerminalLocked() {
	c := g.terminal
	if c == nil {
		return
	}
	for id, p := range c.plans {
		if g.terminalOwnerLocked(p.principal, true) != nil || !g.now().Before(p.review.Expires) {
			delete(c.plans, id)
		}
	}
	for key, t := range c.tickets {
		if g.terminalOwnerLocked(t.principal, true) != nil || !g.now().Before(t.expires) {
			delete(c.tickets, key)
		}
	}
	for _, r := range c.runs {
		if r.closed {
			continue
		}
		if g.terminalOwnerLocked(r.principal, true) != nil || !r.attached && !g.now().Before(r.attachBy) {
			r.closed = true
			r.cancel()
			r.session.Close()
		}
	}
}
func (g *Gateway) closeTerminalLocked() {
	if g.terminal == nil {
		return
	}
	g.terminal.cancel()
	clear(g.terminal.plans)
	clear(g.terminal.tickets)
	for _, r := range g.terminal.runs {
		r.closed = true
		r.cancel()
		r.session.Close()
	}
	g.terminal.manager.Close()
}
func (g *Gateway) TerminalStatus(p Principal) (TerminalStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.terminalOwnerLocked(p, false); e != nil {
		return TerminalStatus{}, e
	}
	out := TerminalStatus{Version: g.terminalVersionLocked(), Profiles: []terminalmanager.Descriptor{}, Sessions: []TerminalSessionStatus{}, Remaining: 64, Isolation: "fixed-profile-service-uid-not-os-sandbox"}
	if g.terminal != nil {
		out.Available = true
		out.Profiles = g.terminal.manager.Profiles()
	}
	if g.state.Terminal != nil {
		out.Remaining -= len(g.state.Terminal.Records)
		for _, r := range g.state.Terminal.Records {
			if r.OwnerID != p.Actor || r.IdentityEpoch != p.IdentityEpoch {
				continue
			}
			runtime := "restart_locked"
			if r.Phase == "closed" {
				runtime = "closed"
			} else if r.Phase == "starting" {
				runtime = "unknown"
			}
			if g.terminal != nil {
				if run := g.terminal.runs[r.ID]; run != nil {
					runtime = "different_session"
					if sameAccountPrincipal(run.principal, p) {
						runtime = "ready"
						if run.closed || run.attached && run.session.Exited() {
							runtime = "closed"
						}
					}
				}
			}
			out.Sessions = append(out.Sessions, TerminalSessionStatus{r.ID, r.Profile, r.ProgramSHA256, r.Binding, r.Phase, runtime})
		}
	}
	return out, nil
}
func (g *Gateway) PreviewTerminal(p Principal, d TerminalDraft) (TerminalReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.terminalOwnerLocked(p, true); e != nil {
		return TerminalReview{}, e
	}
	if g.terminal == nil {
		return TerminalReview{}, fail("terminal_unavailable")
	}
	g.refreshTerminalLocked()
	if d.Version != g.terminalVersionLocked() {
		return TerminalReview{}, fail("config_conflict")
	}
	if len(g.terminal.plans) >= 4 || d.Version >= configurationMaxVersion {
		return TerminalReview{}, fail("capacity")
	}
	r := TerminalReview{ID: NewID(), Operation: d.Operation, Version: d.Version, ConfigVersion: g.state.Version, IdentityVersion: g.state.Identity.Version(), Rows: d.Rows, Cols: d.Cols, Expires: g.now().UTC().Add(2 * time.Minute)}
	switch d.Operation {
	case terminalStartOperation:
		if d.SessionID != "" || d.Rows < 2 || d.Rows > 300 || d.Cols < 2 || d.Cols > 500 || g.state.Terminal != nil && len(g.state.Terminal.Records) >= 64 {
			return TerminalReview{}, fail("terminal_invalid")
		}
		for _, p := range g.terminal.manager.Profiles() {
			if p.Name == d.Profile {
				r.Profile = p
			}
		}
		if r.Profile.Name == "" {
			return TerminalReview{}, fail("terminal_invalid")
		}
		r.SessionID = NewID()
	case terminalStopOperation:
		record, ok := g.terminalRecordLocked(d.SessionID)
		run := g.terminal.runs[d.SessionID]
		if !ok || run == nil || !sameAccountPrincipal(run.principal, p) || d.Profile != "" || d.Rows != 0 || d.Cols != 0 {
			return TerminalReview{}, fail("terminal_invalid")
		}
		r.SessionID = d.SessionID
		r.Profile = terminalmanager.Descriptor{Name: record.Profile, ProgramSHA256: record.ProgramSHA256, Binding: record.Binding}
	default:
		return TerminalReview{}, fail("terminal_invalid")
	}
	r.Digest = ftpHash(r)
	g.terminal.plans[r.ID] = terminalPlan{r, p}
	return r, nil
}
func (g *Gateway) CancelTerminal(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.terminalOwnerLocked(p, true); e != nil {
		return e
	}
	if g.terminal == nil {
		return fail("terminal_unavailable")
	}
	a, ok := g.terminal.plans[id]
	if !ok {
		return fail("plan_missing")
	}
	if !sameAccountPrincipal(a.principal, p) {
		return fail("approval_binding")
	}
	delete(g.terminal.plans, id)
	return nil
}
func terminalPut(s *diskState, r terminalRecord) {
	if s.Terminal == nil {
		s.Terminal = &terminalDisk{Records: []terminalRecord{}}
	}
	for i, old := range s.Terminal.Records {
		if old.ID == r.ID {
			s.Terminal.Records[i] = r
			return
		}
	}
	s.Terminal.Records = append(s.Terminal.Records, r)
}
func (g *Gateway) ExecuteTerminal(p Principal, id, digest, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.terminalOwnerLocked(p, true); e != nil {
		return Job{}, e
	}
	if g.terminal == nil {
		return Job{}, fail("terminal_unavailable")
	}
	if len(key) != 34 || key[:2] != "k-" || !validWOLHex(key[2:], 32) {
		return Job{}, fail("invalid_key")
	}
	index := p.Actor + ":" + key
	if jid, ok := g.state.Keys[index]; ok {
		for _, j := range g.state.Jobs {
			if j.ID == jid {
				if j.PlanID != id || j.Digest != digest || !terminalOperation(j.Operation) {
					return Job{}, fail("idempotency_conflict")
				}
				j.Key = ""
				return g.publicTerminalJob(j), nil
			}
		}
		return Job{}, fail("idempotency_conflict")
	}
	a, ok := g.terminal.plans[id]
	if !ok {
		return Job{}, fail("plan_missing")
	}
	r := a.review
	if !sameAccountPrincipal(a.principal, p) || r.Digest != digest || r.Version != g.terminalVersionLocked() || r.ConfigVersion != g.state.Version || r.IdentityVersion != g.state.Identity.Version() {
		return Job{}, fail("approval_binding")
	}
	if !g.now().Before(r.Expires) {
		return Job{}, fail("approval_expired")
	}
	pending := clone(g.state)
	if pending.Terminal == nil {
		pending.Terminal = &terminalDisk{Records: []terminalRecord{}}
	}
	pending.Terminal.Version++
	job := Job{Operation: r.Operation, Service: r.SessionID, PlanID: id, ID: NewID(), Actor: p.Actor, Digest: digest, Status: "running", Version: r.ConfigVersion, At: g.now().UTC()}
	record, _ := g.terminalRecordLocked(r.SessionID)
	if r.Operation == terminalStartOperation {
		record = terminalRecord{ID: r.SessionID, Profile: r.Profile.Name, ProgramSHA256: r.Profile.ProgramSHA256, Binding: r.Profile.Binding, OwnerID: p.Actor, IdentityEpoch: p.IdentityEpoch, StartJobID: job.ID, Phase: "starting"}
	}
	record.Revision = pending.Terminal.Version
	terminalPut(&pending, record)
	pending.Jobs = append(pending.Jobs, job)
	pending.Keys[index] = job.ID
	raiseStateFeatureSchema(&pending)
	terminal := clone(pending)
	record.Phase = "ready"
	if r.Operation == terminalStopOperation {
		record.Phase = "closed"
	}
	terminalPut(&terminal, record)
	terminal.Jobs[len(terminal.Jobs)-1].Status = "succeeded"
	terminal.Audit = append(terminal.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: r.Operation, Digest: digest, Status: "succeeded", Service: r.SessionID, At: g.now().UTC()})
	if e := stateCapacity(pending); e != nil {
		return Job{}, e
	}
	if e := stateCapacity(terminal); e != nil {
		return Job{}, e
	}
	// Reserve the larger failure receipt before any durable intent or process.
	failed := clone(terminal)
	failed.Jobs[len(failed.Jobs)-1].Status = "failed"
	failed.Jobs[len(failed.Jobs)-1].Code = "terminal_process_unavailable"
	failed.Audit[len(failed.Audit)-1].Status = "failed"
	if e := stateCapacity(failed); e != nil {
		return Job{}, e
	}
	unknown := func(next diskState) (Job, error) {
		g.fence(next)
		job.Status = "unknown"
		job.Code = "persistence_uncertain"
		return g.publicTerminalJob(job), fail("outcome_unknown")
	}
	if e := g.writer.Save(pending); e != nil {
		return unknown(pending)
	}
	g.state = pending
	delete(g.terminal.plans, id)
	if g.terminalOwnerLocked(p, true) != nil || !g.now().Before(r.Expires) {
		return unknown(pending)
	}
	if r.Operation == terminalStartOperation {
		ctx, cancel := context.WithDeadline(context.Background(), p.authority.expires)
		session, e := g.terminal.manager.Start(ctx, r.Profile.Name, r.Rows, r.Cols)
		if e != nil {
			cancel()
			terminal.Jobs[len(terminal.Jobs)-1].Status = "failed"
			terminal.Jobs[len(terminal.Jobs)-1].Code = "terminal_process_unavailable"
			terminal.Audit[len(terminal.Audit)-1].Status = "failed"
			record.Phase = "closed"
			terminalPut(&terminal, record)
			job.Status = "failed"
			job.Code = "terminal_process_unavailable"
		} else {
			g.terminal.runs[r.SessionID] = &terminalRun{principal: p, session: session, cancel: cancel, attachBy: g.now().Add(30 * time.Second)}
		}
	} else {
		run := g.terminal.runs[r.SessionID]
		if run != nil {
			run.closed = true
			run.cancel()
			run.session.Close()
			run.endRecorded = true
		}
	}
	if g.terminalOwnerLocked(p, true) != nil || !g.now().Before(r.Expires) {
		return unknown(pending)
	}
	if e := g.writer.Save(terminal); e != nil {
		return unknown(terminal)
	}
	g.state = terminal
	if g.terminalOwnerLocked(p, true) != nil {
		return unknown(terminal)
	}
	if job.Status != "failed" {
		job.Status = "succeeded"
	}
	return g.publicTerminalJob(job), nil
}
func (g *Gateway) TerminalReceipt(p Principal, id, digest string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.terminalOwnerLocked(p, false); e != nil {
		return Job{}, e
	}
	var found *Job
	for _, j := range g.state.Jobs {
		if terminalOperation(j.Operation) && j.Actor == p.Actor && j.PlanID == id && j.Digest == digest {
			if found != nil {
				return Job{}, fail("idempotency_conflict")
			}
			copy := j
			copy.Key = ""
			found = &copy
		}
	}
	if found == nil {
		return Job{}, fail("plan_missing")
	}
	return g.publicTerminalJob(*found), nil
}
func (g *Gateway) IssueTerminalTicket(p Principal, id string) (TerminalTicket, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.terminalOwnerLocked(p, true); e != nil {
		return TerminalTicket{}, e
	}
	if g.terminal == nil {
		return TerminalTicket{}, fail("terminal_unavailable")
	}
	g.refreshTerminalLocked()
	r := g.terminal.runs[id]
	if r == nil || r.closed || r.attached || !sameAccountPrincipal(r.principal, p) || !g.now().Before(r.attachBy) {
		return TerminalTicket{}, fail("terminal_unavailable")
	}
	for _, ticket := range g.terminal.tickets {
		if ticket.session == id {
			return TerminalTicket{}, fail("terminal_ticket_exists")
		}
	}
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return TerminalTicket{}, fail("terminal_unavailable")
	}
	token := hex.EncodeToString(b[:])
	clear(b[:])
	g.terminal.tickets[sha256.Sum256([]byte(token))] = terminalTicket{id, p, r.attachBy}
	return TerminalTicket{token, id, r.attachBy.UTC()}, nil
}
func (g *Gateway) AttachTerminal(p Principal, token string) (*terminalmanager.Session, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.terminalOwnerLocked(p, true); e != nil {
		return nil, e
	}
	if g.terminal == nil || !validWOLHex(token, 64) {
		return nil, fail("terminal_unavailable")
	}
	hash := sha256.Sum256([]byte(token))
	ticket, ok := g.terminal.tickets[hash]
	if !ok || !sameAccountPrincipal(ticket.principal, p) || !g.now().Before(ticket.expires) {
		return nil, fail("terminal_ticket_invalid")
	}
	delete(g.terminal.tickets, hash)
	r := g.terminal.runs[ticket.session]
	if r == nil || r.closed || r.attached || !sameAccountPrincipal(r.principal, p) {
		return nil, fail("terminal_unavailable")
	}
	r.attached = true
	return r.session, nil
}
func (g *Gateway) finishTerminalEndsLocked() {
	if g.terminal == nil || g.closed || g.state.WriteBlocked || g.state.Terminal == nil {
		return
	}
	for id, run := range g.terminal.runs {
		if run.endRecorded || !run.session.Exited() {
			continue
		}
		if !run.attached && !run.closed {
			continue
		}
		run.endRecorded = true
		r, ok := g.terminalRecordLocked(id)
		if !ok || r.Phase == "closed" {
			continue
		}
		if g.state.Terminal.Version >= configurationMaxVersion {
			continue
		}
		next := clone(g.state)
		next.Terminal.Version++
		r.Revision = next.Terminal.Version
		r.Phase = "closed"
		terminalPut(&next, r)
		var digest string
		for _, j := range next.Jobs {
			if j.ID == r.StartJobID {
				digest = j.Digest
			}
		}
		next.Audit = append(next.Audit, Audit{JobID: r.StartJobID, Actor: r.OwnerID, Action: terminalEndOperation, Digest: digest, Status: "succeeded", Service: id, At: g.now().UTC()})
		if stateCapacity(next) != nil {
			g.fence(next)
			return
		}
		if g.writer.Save(next) != nil {
			g.fence(next)
			return
		}
		g.state = next
	}
}

func (g *Gateway) publicTerminalJob(j Job) Job {
	j.Key = ""
	j.Actor = g.pseudonym("actor", j.Actor)
	return j
}

package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"time"
)

type mcpReview struct {
	plan            MCPGrantPlan
	reviewDeadline  time.Time
	grantDeadline   time.Time
	principal       Principal
	identityVersion uint64
	specs           []Spec
	source          *mcpRecord
	sourceStatus    string
}
type mcpRecord struct {
	retainUntil        time.Time
	grantDeadline      time.Time
	view               MCPGrantView
	principal          Principal
	identityVersion    uint64
	specs              []Spec
	audience           string
	token              [32]byte
	pendingReplacement string
	revokeKey          string
	revokeReceipt      MCPGrantReceipt
}
type mcpReceipt struct {
	receipt MCPGrantReceipt
	until   time.Time
}
type mcpGrantStore struct {
	ownerOffUnknown bool
	processID       string
	observedWall    time.Time
	plans           map[string]mcpReview
	grants          map[string]*mcpRecord
	receipts        map[string]mcpReceipt
}

func mcpOperation(op string) bool {
	return op == mcpGrantCreateOperation || op == mcpGrantRevokeOperation
}
func validMCPAudience(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "/api/mcp/read" || u.RawPath != "" {
		return false
	}
	h, p, e := net.SplitHostPort(u.Host)
	n, ne := strconv.Atoi(p)
	return e == nil && ne == nil && h == "127.0.0.1" && n >= 1024 && n <= 65535 && strconv.Itoa(n) == p && raw == "http://"+u.Host+"/api/mcp/read"
}
func (g *Gateway) mcpOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, false); e != nil {
		return e
	}
	if g.state.Identity == nil || p.authority == nil || !p.authority.issued || !auditFullAccess(p) {
		return fail("forbidden")
	}
	return nil
}
func (g *Gateway) CheckMCPGrantOwner(p Principal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.mcpOwnerLocked(p)
}

// Public times use UTC, but process-local deadlines keep monotonic time.
// Observing a wall clock step backwards also retires existing authority:
// sleeping, corrected, or test clocks must not bring an old approval back.
func (s *mcpGrantStore) observeClock(now time.Time) bool {
	wall := now.UTC()
	backward := !s.observedWall.IsZero() && wall.Before(s.observedWall)
	s.observedWall = wall
	if backward {
		for id := range s.plans {
			s.dropPlan(id)
		}
		for _, record := range s.grants {
			if record.view.Status == "active" {
				record.view.Status = "invalidated"
				clear(record.token[:])
			}
		}
	}
	return !backward
}

// Use whichever deadline comes first. A backward wall correction cannot
// extend monotonic elapsed time, and a suspend that pauses monotonic time
// cannot extend access beyond the published UTC expiry.
func mcpBeforeDeadline(now, deadline, wallExpiry time.Time) bool {
	return now.Before(deadline) && now.UTC().Before(wallExpiry)
}

// Dropping an unused review releases its reservation, never a started replacement.
func (s *mcpGrantStore) dropPlan(id string) {
	if review, ok := s.plans[id]; ok && review.source != nil && review.source.pendingReplacement == id {
		review.source.pendingReplacement = ""
	}
	delete(s.plans, id)
}

func (g *Gateway) mcpStoreLocked() *mcpGrantStore { return g.mcpStoreAtLocked(g.now()) }
func (g *Gateway) mcpStoreAtLocked(now time.Time) *mcpGrantStore {
	if g.mcp == nil {
		g.mcp = &mcpGrantStore{processID: NewID(), plans: map[string]mcpReview{}, grants: map[string]*mcpRecord{}, receipts: map[string]mcpReceipt{}}
	}
	g.mcp.observeClock(now)
	for id, r := range g.mcp.plans {
		if !mcpBeforeDeadline(now, r.reviewDeadline, r.plan.Expires) {
			g.mcp.dropPlan(id)
		}
	}
	for id, r := range g.mcp.grants {
		if !mcpBeforeDeadline(now, r.grantDeadline, r.view.Expires) && r.view.Status == "active" {
			r.view.Status = "expired"
		}
		if !now.Before(r.retainUntil) {
			delete(g.mcp.grants, id)
		}
	}
	for id, r := range g.mcp.receipts {
		if !now.Before(r.until) {
			delete(g.mcp.receipts, id)
		}
	}
	return g.mcp
}
func mcpReceiptKey(p Principal, key string) string { return p.Actor + ":" + p.authority.id + ":" + key }
func mcpValidKey(key string) bool                  { return len(key) >= 3 && len(key) <= 128 }
func (g *Gateway) mcpSpecsLocked(names []string) ([]Spec, error) {
	out := []Spec{}
	for _, name := range names {
		found := false
		for _, s := range g.state.Services {
			if s.Name == name {
				out = append(out, copySpec(s))
				found = true
				break
			}
		}
		if !found {
			return nil, fail("mcp_scope_denied")
		}
	}
	return out, nil
}
func cloneMCPPlan(p MCPGrantPlan) MCPGrantPlan { p.Names = append([]string{}, p.Names...); return p }

// An ended grant is evidence of scope, never an authority or a token source.
func (g *Gateway) mcpRegrantSourceLocked(record *mcpRecord, p Principal, names []string, specs []Spec, audience string) bool {
	return record != nil && !record.view.ReplacementStarted &&
		(record.view.Status == "expired" || record.view.Status == "revoked") &&
		record.principal.Actor == p.Actor &&
		record.principal.IdentityEpoch == p.IdentityEpoch &&
		record.principal.AuthVersion == p.AuthVersion &&
		record.identityVersion == g.state.Identity.Version() &&
		record.view.ConfigVersion == g.state.Version &&
		record.audience == audience &&
		reflect.DeepEqual(record.view.Names, names) &&
		reflect.DeepEqual(record.specs, specs)
}

func (g *Gateway) PreviewMCPGrant(p Principal, req MCPGrantRequest, audience string) (MCPGrantPlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.mcpOwnerLocked(p); e != nil {
		return MCPGrantPlan{}, e
	}
	if g.state.NativeMCPOwnerMode == nativeMCPOwnerOff || !validMCPAudience(audience) {
		return MCPGrantPlan{}, fail("mcp_unavailable")
	}
	if req.Version != g.state.Version {
		return MCPGrantPlan{}, fail("config_conflict")
	}
	if req.TTLSeconds < 60 || req.TTLSeconds > 600 || len(req.Names) < 1 || len(req.Names) > 32 {
		return MCPGrantPlan{}, fail("invalid_input")
	}
	names := append([]string{}, req.Names...)
	sort.Strings(names)
	for i, n := range names {
		if !namePattern.MatchString(n) || i > 0 && names[i-1] == n {
			return MCPGrantPlan{}, fail("invalid_input")
		}
	}
	specs, e := g.mcpSpecsLocked(names)
	if e != nil {
		return MCPGrantPlan{}, e
	}
	now := g.now()
	store := g.mcpStoreAtLocked(now)
	var source *mcpRecord
	if req.SourceGrantID != "" {
		source = store.grants[req.SourceGrantID]
		if !ValidMCPSourceGrantID(req.SourceGrantID) {
			return MCPGrantPlan{}, fail("invalid_input")
		}
		if !g.mcpRegrantSourceLocked(source, p, names, specs, audience) || source.pendingReplacement != "" {
			return MCPGrantPlan{}, fail("mcp_invalidated")
		}
	}
	if len(store.plans) >= 128 {
		return MCPGrantPlan{}, fail("mcp_capacity")
	}
	grantDeadline := now.Add(time.Duration(req.TTLSeconds) * time.Second)
	grantExpiry := grantDeadline.UTC()
	// A clock adjustment between issuing the owner session and this review
	// can make the wall and monotonic orders disagree. Cap each independently.
	if p.authority.expires.Before(grantDeadline) {
		grantDeadline = p.authority.expires
	}
	if ownerExpiry := p.authority.expires.UTC(); ownerExpiry.Before(grantExpiry) {
		grantExpiry = ownerExpiry
	}
	reviewDeadline := now.Add(120 * time.Second)
	reviewExpiry := reviewDeadline.UTC()
	if grantDeadline.Before(reviewDeadline) {
		reviewDeadline = grantDeadline
	}
	if grantExpiry.Before(reviewExpiry) {
		reviewExpiry = grantExpiry
	}
	if !mcpBeforeDeadline(now, reviewDeadline, reviewExpiry) {
		return MCPGrantPlan{}, fail("mcp_expired")
	}
	plan := MCPGrantPlan{ID: NewID(), Operation: mcpGrantCreateOperation, ConfigVersion: req.Version, Names: names, TTLSeconds: req.TTLSeconds, Audience: audience, Expires: reviewExpiry, GrantExpires: grantExpiry, SourceGrantID: req.SourceGrantID}
	review := mcpReview{plan: plan, reviewDeadline: reviewDeadline, grantDeadline: grantDeadline, principal: p, identityVersion: g.state.Identity.Version(), specs: specs, source: source}
	if source != nil {
		review.sourceStatus = source.view.Status
		source.pendingReplacement = plan.ID
	}
	store.plans[plan.ID] = review
	return cloneMCPPlan(plan), nil
}
func (g *Gateway) mcpLiveAtLocked(r *mcpRecord, now time.Time) bool {
	if r.view.Status != "active" {
		return false
	}
	if !mcpBeforeDeadline(now, r.grantDeadline, r.view.Expires) {
		r.view.Status = "expired"
		return false
	}
	if g.authorizeLocked(r.principal, false) != nil || g.state.Identity == nil || g.state.Identity.Version() != r.identityVersion || g.state.Version != r.view.ConfigVersion {
		r.view.Status = "invalidated"
		return false
	}
	s, e := g.mcpSpecsLocked(r.view.Names)
	if e != nil || !reflect.DeepEqual(s, r.specs) {
		r.view.Status = "invalidated"
		return false
	}
	return true
}
func mcpAuditCopy(m *MCPGrantAudit) *MCPGrantAudit {
	if m == nil {
		return nil
	}
	c := *m
	c.Names = append([]string{}, m.Names...)
	return &c
}
func (g *Gateway) mcpNextAuditLocked(p Principal, planID, op string, m *MCPGrantAudit) (diskState, Job) {
	raw, _ := json.Marshal(m)
	d := sha256.Sum256(raw)
	job := Job{ID: NewID(), PlanID: planID, Actor: p.Actor, Operation: op, Digest: hex.EncodeToString(d[:]), Status: "succeeded", Version: g.state.Version, At: g.now().UTC(), MCPGrant: mcpAuditCopy(m)}
	next := clone(g.state)
	if next.Schema < mcpGrantAuditSchema {
		next.Schema = mcpGrantAuditSchema
	}
	next.Jobs = append(next.Jobs, job)
	next.Audit = append(next.Audit, Audit{JobID: job.ID, Actor: p.Actor, Action: op, Digest: job.Digest, Status: job.Status, At: job.At, MCPGrant: mcpAuditCopy(m)})
	return next, job
}
func (g *Gateway) ExecuteMCPGrant(p Principal, id, key, audience string) (MCPGrantOutcome, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.mcpOwnerLocked(p); e != nil {
		return MCPGrantOutcome{}, e
	}
	if !mcpValidKey(key) {
		return MCPGrantOutcome{}, fail("invalid_key")
	}
	if g.state.NativeMCPOwnerMode == nativeMCPOwnerOff {
		return MCPGrantOutcome{}, fail("mcp_unavailable")
	}
	now := g.now()
	store := g.mcpStoreAtLocked(now)
	rk := mcpReceiptKey(p, key)
	if old, ok := store.receipts[rk]; ok {
		if old.receipt.PlanID != id || old.receipt.Operation != mcpGrantCreateOperation {
			return MCPGrantOutcome{}, fail("idempotency_conflict")
		}
		return MCPGrantOutcome{Receipt: old.receipt}, nil
	}
	review, ok := store.plans[id]
	if !ok {
		return MCPGrantOutcome{}, fail("plan_missing")
	}
	if review.principal.authority != p.authority || review.principal.Actor != p.Actor || review.plan.Audience != audience {
		return MCPGrantOutcome{}, fail("approval_binding")
	}
	if review.plan.ConfigVersion != g.state.Version || review.identityVersion != g.state.Identity.Version() {
		return MCPGrantOutcome{}, fail("config_conflict")
	}
	active := 0
	for _, r := range store.grants {
		if g.mcpLiveAtLocked(r, now) {
			active++
		}
	}
	if active >= 64 || len(store.grants) >= 256 || len(store.receipts)+len(store.grants)+2 > 256 {
		return MCPGrantOutcome{}, fail("mcp_capacity")
	}
	specs, e := g.mcpSpecsLocked(review.plan.Names)
	if e != nil || !reflect.DeepEqual(specs, review.specs) {
		return MCPGrantOutcome{}, fail("config_conflict")
	}
	if review.source != nil {
		source := store.grants[review.plan.SourceGrantID]
		if source != review.source || source.pendingReplacement != id || source.view.Status != review.sourceStatus ||
			!g.mcpRegrantSourceLocked(source, p, review.plan.Names, specs, audience) {
			store.dropPlan(id)
			return MCPGrantOutcome{}, fail("mcp_invalidated")
		}
	}
	m := &MCPGrantAudit{GrantID: NewID(), Names: append([]string{}, review.plan.Names...), Expires: review.plan.GrantExpires, ConfigVersion: g.state.Version}
	next, job := g.mcpNextAuditLocked(p, id, mcpGrantCreateOperation, m)
	if e = stateCapacity(next); e != nil {
		return MCPGrantOutcome{}, e
	}
	var random [32]byte
	if _, e = rand.Read(random[:]); e != nil {
		return MCPGrantOutcome{}, fail("mcp_unavailable")
	}
	secret := []byte(hex.EncodeToString(random[:]))
	clear(random[:])
	defer clear(secret)
	token := sha256.Sum256(secret)
	if review.source != nil {
		// Consume before I/O. Even a lost or uncertain receipt cannot reopen
		// the original ended grant as a further replacement source.
		review.source.view.ReplacementStarted = true
	}
	store.dropPlan(id)
	receipt := MCPGrantReceipt{ID: job.ID, PlanID: id, GrantID: m.GrantID, Operation: job.Operation, Status: "succeeded", Expires: m.Expires}
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		receipt.Status = "unknown"
		store.receipts[rk] = mcpReceipt{receipt: receipt, until: g.now().Add(15 * time.Minute)}
		return MCPGrantOutcome{}, fail("outcome_unknown")
	}
	g.state = next
	issuedAt := g.now()
	clockContinued := store.observeClock(issuedAt)
	record := &mcpRecord{retainUntil: review.grantDeadline.Add(15 * time.Minute), grantDeadline: review.grantDeadline, view: MCPGrantView{PlanID: id, ID: m.GrantID, Names: append([]string{}, m.Names...), Expires: m.Expires, ConfigVersion: m.ConfigVersion, Status: "active"}, principal: p, identityVersion: review.identityVersion, specs: specs, audience: audience}
	store.grants[m.GrantID] = record
	store.receipts[rk] = mcpReceipt{receipt: receipt, until: issuedAt.Add(15 * time.Minute)}
	// The audit is durable even if storage outlasted the reviewed grant.
	// Observe that boundary while holding the lock, before returning a
	// bearer or registering its digest. Later clock rollback cannot revive it.
	if !mcpBeforeDeadline(issuedAt, review.grantDeadline, m.Expires) {
		record.view.Status = "expired"
		return MCPGrantOutcome{Receipt: receipt}, nil
	}
	if !clockContinued {
		record.view.Status = "invalidated"
		return MCPGrantOutcome{Receipt: receipt}, nil
	}
	record.token = token
	return MCPGrantOutcome{Receipt: receipt, Secret: &MCPGrantSecret{value: append([]byte{}, secret...)}}, nil
}
func (g *Gateway) CancelMCPGrant(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.mcpOwnerLocked(p); e != nil {
		return e
	}
	s := g.mcpStoreLocked()
	r, ok := s.plans[id]
	if !ok {
		return fail("plan_missing")
	}
	if r.principal.authority != p.authority {
		return fail("approval_binding")
	}
	s.dropPlan(id)
	return nil
}
func (g *Gateway) MCPGrantReceipt(p Principal, id, key string) (MCPGrantReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.mcpOwnerLocked(p); e != nil {
		return MCPGrantReceipt{}, e
	}
	r, ok := g.mcpStoreLocked().receipts[mcpReceiptKey(p, key)]
	if !ok || r.receipt.PlanID != id {
		return MCPGrantReceipt{}, fail("mcp_receipt_missing")
	}
	return r.receipt, nil
}
func (g *Gateway) ListMCPGrants(p Principal) (MCPGrantList, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.mcpOwnerLocked(p); e != nil {
		return MCPGrantList{}, e
	}
	now := g.now()
	s := g.mcpStoreAtLocked(now)
	out := MCPGrantList{ObservedAt: now.UTC(), ProcessID: s.processID, Available: g.state.NativeMCPOwnerMode != nativeMCPOwnerOff, ConfigVersion: g.state.Version, Items: []MCPGrantView{}}
	if s.ownerOffUnknown {
		out.Reason = "mcp_owner_off_unknown"
	} else if !out.Available {
		out.Reason = "mcp_disabled_by_owner"
	}
	for _, r := range s.grants {
		if r.principal.Actor != p.Actor {
			continue
		}
		g.mcpLiveAtLocked(r, now)
		v := r.view
		v.Names = append([]string{}, v.Names...)
		out.Items = append(out.Items, v)
	}
	sort.Slice(out.Items, func(i, j int) bool { return out.Items[i].ID < out.Items[j].ID })
	return out, nil
}
func (g *Gateway) RevokeMCPGrant(p Principal, id, key string) (MCPGrantReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.mcpOwnerLocked(p); e != nil {
		return MCPGrantReceipt{}, e
	}
	if !mcpValidKey(key) {
		return MCPGrantReceipt{}, fail("invalid_key")
	}
	now := g.now()
	s := g.mcpStoreAtLocked(now)
	rk := mcpReceiptKey(p, key)
	if old, ok := s.receipts[rk]; ok {
		if old.receipt.Operation != mcpGrantRevokeOperation || old.receipt.GrantID != id {
			return MCPGrantReceipt{}, fail("idempotency_conflict")
		}
		return old.receipt, nil
	}
	r, ok := s.grants[id]
	if !ok || r.principal.Actor != p.Actor {
		return MCPGrantReceipt{}, fail("mcp_grant_missing")
	}
	if r.revokeKey != "" {
		return MCPGrantReceipt{}, fail("idempotency_conflict")
	}
	// The owner reviewed an active grant. Recheck under the mutation lock:
	// expiry or invalidation after the inventory read is not a successful revoke.
	// An exact retry above can still recover a previously committed receipt.
	if !g.mcpLiveAtLocked(r, now) {
		if r.view.Status == "expired" {
			return MCPGrantReceipt{}, fail("mcp_expired")
		}
		return MCPGrantReceipt{}, fail("mcp_invalidated")
	}
	r.view.Status = "revoked"
	r.retainUntil = g.now().Add(15 * time.Minute)
	r.revokeKey = rk
	m := &MCPGrantAudit{GrantID: id, Names: append([]string{}, r.view.Names...), Expires: r.view.Expires, ConfigVersion: r.view.ConfigVersion}
	next, job := g.mcpNextAuditLocked(p, "", mcpGrantRevokeOperation, m)
	receipt := MCPGrantReceipt{ID: job.ID, PlanID: "", GrantID: id, Operation: job.Operation, Status: "succeeded", Expires: m.Expires}
	var saveErr error
	if e := stateCapacity(next); e != nil {
		g.fence(clone(g.state))
		saveErr = fail("audit_unavailable")
	} else if e = g.writer.Save(next); e != nil {
		g.fence(next)
		saveErr = fail("outcome_unknown")
	} else {
		g.state = next
	}
	if saveErr != nil {
		receipt.Status = "unknown"
	}
	r.revokeReceipt = receipt
	s.receipts[rk] = mcpReceipt{receipt: receipt, until: g.now().Add(15 * time.Minute)}
	return receipt, saveErr
}
func (g *Gateway) ReadMCPGrant(ctx context.Context, token, audience string) (MCPReadResult, error) {
	if ctx.Err() != nil {
		return MCPReadResult{}, ctx.Err()
	}
	if len(token) != 64 {
		return MCPReadResult{}, fail("unauthorized")
	}
	hash := sha256.Sum256([]byte(token))
	// Never enqueue read goroutines behind durable writer I/O. A busy reader
	// retries as a new bounded request; no detached waiter survives cancellation.
	if !g.mu.TryLock() {
		return MCPReadResult{}, fail("mcp_busy")
	}
	defer g.mu.Unlock()
	if g.mcp == nil || g.closed || g.state.NativeMCPOwnerMode == nativeMCPOwnerOff {
		return MCPReadResult{}, fail("unauthorized")
	}
	now := g.now()
	if !g.mcp.observeClock(now) {
		return MCPReadResult{}, fail("unauthorized")
	}
	var found *mcpRecord
	for _, r := range g.mcp.grants {
		if subtle.ConstantTimeCompare(r.token[:], hash[:]) == 1 {
			found = r
			break
		}
	}
	if found == nil || found.audience != audience || !g.mcpLiveAtLocked(found, now) {
		return MCPReadResult{}, fail("unauthorized")
	}
	if ctx.Err() != nil {
		return MCPReadResult{}, ctx.Err()
	}
	out := MCPReadResult{ConfigVersion: g.state.Version, Services: []MCPReadService{}, EvidenceAt: now.UTC()}
	for _, s := range found.specs {
		out.Services = append(out.Services, MCPReadService{Name: s.Name, Kind: serviceKind(s), Enabled: s.Enabled, Runtime: g.runtime[s.Name]})
	}
	return out, nil
}

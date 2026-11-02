package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

type AccessLogState struct {
	Version  uint64          `json:"version"`
	Policy   AccessLogPolicy `json:"policy"`
	Status   string          `json:"status"`
	Dropped  uint64          `json:"dropped"`
	Retained int             `json:"retained"`
}
type AccessLogPlan struct {
	ID            string          `json:"id"`
	Version       uint64          `json:"version"`
	ConfigVersion uint64          `json:"configVersion"`
	Before        AccessLogPolicy `json:"before"`
	After         AccessLogPolicy `json:"after"`
	Expires       time.Time       `json:"expires"`
	identity      Plan
}

func (g *Gateway) accessLogOwnerLocked(p Principal, write bool) error {
	if e := g.authorizeLocked(p, write); e != nil {
		return e
	}
	if !auditFullAccess(p) {
		return fail("forbidden")
	}
	if write && g.state.WriteBlocked {
		return fail("recovery_required")
	}
	return nil
}
func (g *Gateway) AccessLogPolicy(p Principal) (AccessLogState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.accessLogOwnerLocked(p, false); e != nil {
		return AccessLogState{}, e
	}
	s := g.accessLogs
	s.mu.Lock()
	defer s.mu.Unlock()
	status := "ready"
	if s.blocked {
		status = "blocked"
	}
	retained := 0
	cutoff := g.now().Add(-time.Duration(s.data.Policy.RetentionHours) * time.Hour)
	for _, r := range s.data.Events {
		if !r.At.Before(cutoff) {
			retained++
		}
	}
	return AccessLogState{s.data.Version, s.data.Policy, status, s.dropped.Load(), retained}, nil
}
func (g *Gateway) PreviewAccessLog(p Principal, version uint64, policy AccessLogPolicy) (AccessLogPlan, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.accessLogOwnerLocked(p, true); e != nil {
		return AccessLogPlan{}, e
	}
	if !validAccessPolicy(policy) {
		return AccessLogPlan{}, fail("invalid_access_log_policy")
	}
	s := g.accessLogs
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blocked {
		return AccessLogPlan{}, fail("access_log_blocked")
	}
	if version != s.data.Version {
		return AccessLogPlan{}, fail("config_conflict")
	}
	if g.accessLogPlans == nil {
		g.accessLogPlans = map[string]AccessLogPlan{}
	}
	for id, plan := range g.accessLogPlans {
		if !g.now().Before(plan.Expires) {
			delete(g.accessLogPlans, id)
		}
	}
	if len(g.accessLogPlans) >= 64 {
		return AccessLogPlan{}, fail("access_log_busy")
	}
	bound := Plan{Actor: p.Actor, Session: p.Session, authority: p.authority, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion}
	if g.state.Identity != nil {
		bound.IdentityVersion = g.state.Identity.Version()
	}
	plan := AccessLogPlan{NewID(), version, g.state.Version, s.data.Policy, policy, g.now().Add(2 * time.Minute), bound}
	g.accessLogPlans[plan.ID] = plan
	return plan, nil
}
func (g *Gateway) CancelAccessLog(p Principal, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.accessLogOwnerLocked(p, true); e != nil {
		return e
	}
	plan, ok := g.accessLogPlans[id]
	if !ok {
		return fail("plan_missing")
	}
	if !g.planIdentityMatchesLocked(p, plan.identity) {
		return fail("approval_binding")
	}
	delete(g.accessLogPlans, id)
	return nil
}
func accessKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// Receipts are read-only evidence, never a restored approval. The subject and
// credential generation remain stable across process/session renewal; live
// authorization and full-owner checks still precede every read. Execute plans
// separately bind the exact session and per-process authority.
func (g *Gateway) accessBinding(p Principal) string {
	b, _ := json.Marshal(struct {
		Purpose, Actor, Epoch string
		Auth                  uint64
	}{"web-access-receipt-v1", p.Actor, p.IdentityEpoch, p.AuthVersion})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func (g *Gateway) accessReceiptLocked(p Principal, id, key string) (AccessLogReceipt, error) {
	s := g.accessLogs
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(key) < 3 || len(key) > 128 || len(id) != 48 {
		return AccessLogReceipt{}, fail("invalid_key")
	}
	binding, hash := g.accessBinding(p), accessKey(key)
	for _, r := range s.data.Receipts {
		if r.Binding == binding && r.KeyHash == hash {
			if r.PlanID != id {
				return AccessLogReceipt{}, fail("invalid_key")
			}
			return r.AccessLogReceipt, nil
		}
	}
	return AccessLogReceipt{}, fail("access_log_receipt_missing")
}
func (g *Gateway) AccessLogReceipt(p Principal, id, key string) (AccessLogReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.accessLogOwnerLocked(p, false); e != nil {
		return AccessLogReceipt{}, e
	}
	if g.accessLogUnknown != nil {
		if r, ok := g.accessLogUnknown[g.accessBinding(p)+":"+id+":"+accessKey(key)]; ok {
			return r, nil
		}
	}
	return g.accessReceiptLocked(p, id, key)
}
func (g *Gateway) ExecuteAccessLog(p Principal, id, key string) (AccessLogReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.accessLogOwnerLocked(p, true); e != nil {
		return AccessLogReceipt{}, e
	}
	if len(key) < 3 || len(key) > 128 || len(id) != 48 {
		return AccessLogReceipt{}, fail("invalid_key")
	}
	if r, e := g.accessReceiptLocked(p, id, key); e == nil {
		return r, nil
	} else if e.Error() != "access_log_receipt_missing" {
		return AccessLogReceipt{}, e
	}
	plan, ok := g.accessLogPlans[id]
	if !ok {
		return AccessLogReceipt{}, fail("plan_missing")
	}
	if !g.planIdentityMatchesLocked(p, plan.identity) {
		return AccessLogReceipt{}, fail("approval_binding")
	}
	if !g.now().Before(plan.Expires) {
		return AccessLogReceipt{}, fail("plan_expired")
	}
	if plan.ConfigVersion != g.state.Version {
		return AccessLogReceipt{}, fail("config_conflict")
	}
	s := g.accessLogs
	s.mu.Lock()
	version, blocked := s.data.Version, s.blocked
	s.mu.Unlock()
	if blocked {
		return AccessLogReceipt{}, fail("access_log_blocked")
	}
	if version != plan.Version {
		return AccessLogReceipt{}, fail("config_conflict")
	}
	receipt := AccessLogReceipt{NewID(), id, "succeeded", version + 1}
	record := accessLogRecordedReceipt{receipt, g.accessBinding(p), accessKey(key), g.now().UTC(), plan.After}
	e := s.applyRecordedPolicy(plan.After, record)
	delete(g.accessLogPlans, id)
	if e != nil {
		receipt.Status = "unknown"
		if g.accessLogUnknown == nil {
			g.accessLogUnknown = map[string]AccessLogReceipt{}
		}
		g.accessLogUnknown[record.Binding+":"+id+":"+record.KeyHash] = receipt
	}
	return receipt, nil
}

type AccessLogQuery struct {
	Cursor      string `json:"cursor,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	Service     string `json:"service,omitempty"`
	Method      string `json:"method,omitempty"`
	StatusClass int    `json:"statusClass,omitempty"`
	From        string `json:"from,omitempty"`
	Until       string `json:"until,omitempty"`
}
type AccessLogPage struct {
	Cursor     string           `json:"cursor"`
	Entries    []AccessLogEntry `json:"entries"`
	NextCursor string           `json:"nextCursor,omitempty"`
	SnapshotAt time.Time        `json:"snapshotAt"`
}
type accessCursor struct {
	Upper, Before, Pruned, Version uint64
	At, Expires                    time.Time
}

func accessQueryBinding(p Principal, q AccessLogQuery) []byte {
	q.Cursor = ""
	raw, _ := json.Marshal(q)
	base := auditBinding(p, AuditQuery{})
	return append(append([]byte("web-access-v1\x00"), base...), raw...)
}
func (g *Gateway) accessCursorEncode(p Principal, q AccessLogQuery, c accessCursor) (string, error) {
	a, e := g.auditCipher()
	if e != nil {
		return "", e
	}
	nonce := make([]byte, a.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return "", e
	}
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(a.Seal(nonce, nonce, b, accessQueryBinding(p, q))), nil
}
func (g *Gateway) QueryAccessLog(p Principal, q AccessLogQuery) (AccessLogPage, error) {
	select {
	case g.auditBudget <- struct{}{}:
		defer func() { <-g.auditBudget }()
	default:
		return AccessLogPage{}, fail("access_log_busy")
	}
	if q.Limit == 0 {
		q.Limit = 25
	}
	if q.Limit < 1 || q.Limit > 100 || len(q.Cursor) > 2048 || q.Service != "" && !namePattern.MatchString(q.Service) || q.Method != "" && accessMethod(q.Method) != q.Method || q.StatusClass != 0 && (q.StatusClass < 1 || q.StatusClass > 5) {
		return AccessLogPage{}, fail("invalid_access_log_query")
	}
	_, from, until, e := normalizeAudit(AuditQuery{From: q.From, Until: q.Until})
	if e != nil {
		return AccessLogPage{}, fail("invalid_access_log_query")
	}
	if !from.IsZero() {
		q.From = from.Format(time.RFC3339Nano)
	}
	if !until.IsZero() {
		q.Until = until.Format(time.RFC3339Nano)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.authorizeLocked(p, false); e != nil {
		return AccessLogPage{}, e
	}
	if q.Service != "" && !auditAccess(p, q.Service) {
		return AccessLogPage{}, fail("forbidden")
	}
	s := g.accessLogs
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blocked {
		return AccessLogPage{}, fail("access_log_blocked")
	}
	now := g.now().UTC()
	c := accessCursor{s.data.Next + 1, s.data.Next + 1, s.data.Pruned, s.data.Version, now, now.Add(10 * time.Minute)}
	if q.Cursor != "" {
		a, _ := g.auditCipher()
		b, e := base64.RawURLEncoding.Strict().DecodeString(q.Cursor)
		if e != nil || len(b) < a.NonceSize()+a.Overhead() {
			return AccessLogPage{}, fail("invalid_access_log_cursor")
		}
		plain, e := a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], accessQueryBinding(p, q))
		if e != nil || json.Unmarshal(plain, &c) != nil || c.Upper > s.data.Next+1 || c.Before > c.Upper {
			return AccessLogPage{}, fail("invalid_access_log_cursor")
		}
		if !now.Before(c.Expires) || c.Pruned != s.data.Pruned || c.Version != s.data.Version {
			return AccessLogPage{}, fail("access_log_cursor_expired")
		}
	}
	page := AccessLogPage{Entries: []AccessLogEntry{}, SnapshotAt: c.At}
	page.Cursor, e = g.accessCursorEncode(p, q, c)
	if e != nil {
		return page, e
	}
	cutoff := now.Add(-time.Duration(s.data.Policy.RetentionHours) * time.Hour)
	for i := len(s.data.Events) - 1; i >= 0; i-- {
		r := s.data.Events[i]
		if r.Sequence >= c.Before || r.Sequence >= c.Upper || r.At.Before(cutoff) || !auditAccess(p, r.Service) || q.Service != "" && q.Service != r.Service || q.Method != "" && q.Method != r.Method || q.StatusClass != 0 && q.StatusClass != r.Status/100 || !from.IsZero() && r.At.Before(from) || !until.IsZero() && !r.At.Before(until) {
			continue
		}
		if len(page.Entries) == q.Limit {
			c.Before = s.data.Events[i+1].Sequence
			page.NextCursor, e = g.accessCursorEncode(p, q, c)
			break
		}
		page.Entries = append(page.Entries, r.AccessLogEntry)
	}
	return page, e
}

package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

type BulkStopReviewItem struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	ChildPlanID  string `json:"childPlanId"`
	BeforeDigest string `json:"beforeDigest"`
	AfterDigest  string `json:"afterDigest"`
}
type BulkStopReview struct {
	BatchID           string               `json:"batchId"`
	Digest            string               `json:"digest"`
	BaseVersion       uint64               `json:"baseVersion"`
	ExpiresAt         time.Time            `json:"expiresAt"`
	Items             []BulkStopReviewItem `json:"items"`
	Semantics         string               `json:"semantics"`
	Restart           string               `json:"restart"`
	CapacityGuarantee string               `json:"capacityGuarantee"`
}
type BulkStopItemStatus struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	ChildPlanID string `json:"childPlanId"`
	State       string `json:"state"`
	JobID       string `json:"jobId,omitempty"`
	Code        string `json:"code,omitempty"`
	Version     uint64 `json:"version,omitempty"`
}
type BulkStopStatus struct {
	BatchID         string               `json:"batchId"`
	Digest          string               `json:"digest"`
	State           string               `json:"state"`
	BaseVersion     uint64               `json:"baseVersion"`
	ExpectedVersion uint64               `json:"expectedVersion"`
	AcceptedAt      *time.Time           `json:"acceptedAt,omitempty"`
	DeadlineAt      *time.Time           `json:"deadlineAt,omitempty"`
	CancelRequested bool                 `json:"cancelRequested"`
	Code            string               `json:"code,omitempty"`
	Items           []BulkStopItemStatus `json:"items"`
	FinishedAt      *time.Time           `json:"finishedAt,omitempty"`
}
type BulkStopReceiptQuery struct {
	Name        string `json:"name"`
	ChildPlanID string `json:"childPlanId"`
}
type BulkStopReceiptJob struct {
	ID      string    `json:"id"`
	Status  string    `json:"status"`
	Code    string    `json:"code,omitempty"`
	Version uint64    `json:"version"`
	At      time.Time `json:"at"`
}
type BulkStopReceipt struct {
	Name        string              `json:"name"`
	ChildPlanID string              `json:"childPlanId"`
	Observation string              `json:"observation"`
	Job         *BulkStopReceiptJob `json:"job,omitempty"`
}

type bulkStopItem struct {
	before Spec
	key    string
}
type bulkStopBatch struct {
	review          BulkStopReview
	status          BulkStopStatus
	owner           Principal
	identityVersion uint64
	items           []bulkStopItem
	payloadBytes    int
}

func bulkStopKind(s Spec) bool {
	return s.Kind == "" || s.Kind == "tcp" || s.Kind == "udp" || s.Kind == "http" || s.Kind == "static"
}
func (g *Gateway) bulkStopOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, true); e != nil {
		return e
	}
	if g.state.Identity == nil || p.authority == nil || !p.authority.issued || !g.activeIssuedAuthorityLocked(p.authority) {
		return fail("bulk_stop_identity_required")
	}
	return nil
}
func bulkStopCounts(s diskState, n int) bool {
	if n < 1 || n > 128 || !configurationRecordsFit(s) || len(s.Snapshots) > stopSnapshotLimit-n || len(s.Jobs) > 10000-n || len(s.Keys) > 10000-n || s.Version > configurationMaxVersion-uint64(n) {
		return false
	}
	running := 0
	for _, j := range s.Jobs {
		if j.Status == "running" {
			running++
		}
	}
	return len(s.Audit) <= 20000-running-n
}

// The wire contract uses UTC, independent of the server's location. Only
// normalize detached results so internal deadline clocks keep monotonic data.
func copyBulkStatus(s BulkStopStatus) BulkStopStatus {
	s.Items = append([]BulkStopItemStatus(nil), s.Items...)
	if s.AcceptedAt != nil {
		v := s.AcceptedAt.UTC()
		s.AcceptedAt = &v
	}
	if s.DeadlineAt != nil {
		v := s.DeadlineAt.UTC()
		s.DeadlineAt = &v
	}
	if s.FinishedAt != nil {
		v := s.FinishedAt.UTC()
		s.FinishedAt = &v
	}
	return s
}
func copyBulkReview(s BulkStopReview) BulkStopReview {
	s.ExpiresAt = s.ExpiresAt.UTC()
	s.Items = append([]BulkStopReviewItem(nil), s.Items...)
	return s
}
func (g *Gateway) finishBulkStopLocked(b *bulkStopBatch, state, code string) {
	b.status.State = state
	b.status.Code = bulkStopSafeCode(code)
	now := g.now()
	b.status.FinishedAt = &now
	for i := range b.status.Items {
		if b.status.Items[i].State == "pending" {
			b.status.Items[i].State = "not_attempted"
		}
	}
	b.items = nil
	b.payloadBytes = 0
	if g.bulkStopActive == b.review.BatchID {
		g.bulkStopActive = ""
	}
}
func (g *Gateway) expireBulkStopsLocked() {
	now := g.now()
	for id, b := range g.bulkStops {
		if b.status.State == "prepared" && !now.Before(b.review.ExpiresAt) {
			g.finishBulkStopLocked(b, "expired", "approval_expired")
		}
		if b.status.FinishedAt != nil && !now.Before(b.status.FinishedAt.Add(30*time.Minute)) {
			delete(g.bulkStops, id)
		}
	}
}
func (g *Gateway) PreviewBulkStop(p Principal, names []string, version uint64) (BulkStopReview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.bulkStopOwnerLocked(p); e != nil {
		return BulkStopReview{}, e
	}
	if g.state.WriteBlocked {
		return BulkStopReview{}, fail("recovery_required")
	}
	if len(names) < 1 || len(names) > 128 || version > configurationMaxVersion {
		return BulkStopReview{}, fail("invalid_input")
	}
	if version != g.state.Version {
		return BulkStopReview{}, fail("config_conflict")
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	for i, n := range sorted {
		if !namePattern.MatchString(n) || (i > 0 && sorted[i-1] == n) {
			return BulkStopReview{}, fail("invalid_input")
		}
	}
	if !bulkStopCounts(g.state, len(sorted)) {
		return BulkStopReview{}, fail("capacity")
	}
	g.expireBulkStopsLocked()
	prepared, owned, totalBytes := 0, 0, 0
	for _, b := range g.bulkStops {
		totalBytes += b.payloadBytes
		if b.status.State == "prepared" {
			prepared++
			if b.owner.Actor == p.Actor && b.owner.Session == p.Session {
				owned++
			}
		}
	}
	if prepared >= 8 || owned >= 2 {
		return BulkStopReview{}, fail("bulk_stop_busy")
	}
	if len(g.bulkStops) >= 16 {
		for id, b := range g.bulkStops {
			if b.status.State == "expired" && !g.now().Before(b.review.ExpiresAt) {
				delete(g.bulkStops, id)
			}
		}
	}
	if len(g.bulkStops) >= 16 {
		return BulkStopReview{}, fail("bulk_stop_busy")
	}
	selected := make([]Spec, 0, len(sorted))
	bytes := 0
	for _, name := range sorted {
		found := false
		var before Spec
		for _, s := range g.state.Services {
			if s.Name == name {
				before = s
				found = true
				break
			}
		}
		if !found || !auditAccess(p, name) {
			return BulkStopReview{}, fail("forbidden")
		}
		if !bulkStopKind(before) {
			return BulkStopReview{}, fail("bulk_stop_unsupported_kind")
		}
		if !before.Enabled {
			return BulkStopReview{}, fail("bulk_stop_not_enabled")
		}
		after := copySpec(before)
		after.Enabled = false
		if e := validate(after); e != nil {
			return BulkStopReview{}, e
		}
		if e := g.sharedHTTPAuthorityLocked(p, after); e != nil {
			return BulkStopReview{}, e
		}
		if e := g.networkOwnerLocked(p, after); e != nil {
			return BulkStopReview{}, e
		}
		if e := validateRedirectManagementHost(after, g.managementHost); e != nil {
			return BulkStopReview{}, e
		}
		if e := validateManagementPort(after, g.managementPort); e != nil {
			return BulkStopReview{}, e
		}
		next := configServices(g.state.Services, after)
		if e := validateServices(next); e != nil {
			return BulkStopReview{}, e
		}
		if e := validatePrivateManagementChains(next, g.managementPort); e != nil {
			return BulkStopReview{}, e
		}
		raw, e := json.Marshal(before)
		if e != nil {
			return BulkStopReview{}, fail("invalid_spec")
		}
		bytes += len(raw)
		if bytes > 8<<20 || totalBytes+bytes > 16<<20 {
			return BulkStopReview{}, fail("bulk_stop_busy")
		}
		selected = append(selected, before)
	}
	privateOwner := p
	privateOwner.ServiceNames = map[string]bool{}
	for name, allowed := range p.ServiceNames {
		privateOwner.ServiceNames[name] = allowed
	}
	b := &bulkStopBatch{owner: privateOwner, identityVersion: g.state.Identity.Version(), payloadBytes: bytes}
	b.review = BulkStopReview{BatchID: NewID(), BaseVersion: version, ExpiresAt: g.now().Add(2 * time.Minute), Semantics: "sequential-stop-no-rollback", Restart: "unresolved-no-resume", CapacityGuarantee: "counts-only-per-item-byte-check"}
	for _, before := range selected {
		before = copySpec(before)
		after := copySpec(before)
		after.Enabled = false
		id := NewID()
		b.review.Items = append(b.review.Items, BulkStopReviewItem{Name: before.Name, Kind: serviceKind(before), ChildPlanID: id, BeforeDigest: digest(before), AfterDigest: digest(after)})
		b.items = append(b.items, bulkStopItem{before: before, key: NewID()})
	}
	raw, _ := json.Marshal(struct {
		Protocol                         int
		Review                           BulkStopReview
		Actor, Session, Authority, Epoch string
		AuthVersion, IdentityVersion     uint64
		Role                             string
		Scoped                           bool
		Services                         map[string]bool
	}{1, copyBulkReview(b.review), p.Actor, p.Session, p.authority.id, p.IdentityEpoch, p.AuthVersion, b.identityVersion, p.Role, p.Scoped, p.ServiceNames})
	sum := sha256.Sum256(raw)
	b.review.Digest = hex.EncodeToString(sum[:])
	b.status = BulkStopStatus{BatchID: b.review.BatchID, Digest: b.review.Digest, State: "prepared", BaseVersion: version, ExpectedVersion: version}
	for _, item := range b.review.Items {
		b.status.Items = append(b.status.Items, BulkStopItemStatus{Name: item.Name, Kind: item.Kind, ChildPlanID: item.ChildPlanID, State: "pending"})
	}
	if g.bulkStops == nil {
		g.bulkStops = map[string]*bulkStopBatch{}
	}
	g.bulkStops[b.review.BatchID] = b
	return copyBulkReview(b.review), nil
}
func (g *Gateway) bulkStopLookupLocked(p Principal, id string) (*bulkStopBatch, error) {
	if e := g.authorizeLocked(p, false); e != nil {
		return nil, e
	}
	g.expireBulkStopsLocked()
	b := g.bulkStops[id]
	if b == nil || b.owner.Actor != p.Actor || b.owner.Session != p.Session || b.owner.authority != p.authority {
		return nil, fail("bulk_stop_unavailable")
	}
	return b, nil
}
func (g *Gateway) bulkStopReadAllowedLocked(p Principal, b *bulkStopBatch) bool {
	for _, item := range b.review.Items {
		if !auditAccess(p, item.Name) {
			return false
		}
		found := false
		for _, spec := range g.state.Services {
			if spec.Name == item.Name {
				found = true
				if g.sharedHTTPAuthorityLocked(p, spec) != nil {
					return false
				}
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func (g *Gateway) StartBulkStop(p Principal, id, digest string, confirm bool) (BulkStopStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.bulkStopOwnerLocked(p); e != nil {
		return BulkStopStatus{}, e
	}
	b, e := g.bulkStopLookupLocked(p, id)
	if e != nil {
		return BulkStopStatus{}, e
	}
	if !g.bulkStopReadAllowedLocked(p, b) {
		return BulkStopStatus{}, fail("bulk_stop_unavailable")
	}
	if !confirm {
		return BulkStopStatus{}, fail("confirmation_required")
	}
	if digest != b.review.Digest {
		return BulkStopStatus{}, fail("bulk_stop_mismatch")
	}
	g.expireBulkStopsLocked()
	if b.status.State != "prepared" {
		return copyBulkStatus(b.status), nil
	}
	if g.bulkStopActive != "" {
		return BulkStopStatus{}, fail("bulk_stop_busy")
	}
	if g.state.WriteBlocked {
		return BulkStopStatus{}, fail("recovery_required")
	}
	now := g.now()
	deadline := now.Add(30 * time.Minute)
	if p.authority.expires.Before(deadline) {
		deadline = p.authority.expires
	}
	b.status.State = "running"
	b.status.AcceptedAt = &now
	b.status.DeadlineAt = &deadline
	g.bulkStopActive = id
	g.bulkStopWorkers.Add(1)
	go g.runBulkStop(id)
	return copyBulkStatus(b.status), nil
}
func (g *Gateway) BulkStopStatus(p Principal, id string) (BulkStopStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, e := g.bulkStopLookupLocked(p, id)
	if e != nil {
		return BulkStopStatus{}, e
	}
	if !g.bulkStopReadAllowedLocked(p, b) {
		return BulkStopStatus{}, fail("bulk_stop_unavailable")
	}
	g.expireBulkStopsLocked()
	return copyBulkStatus(b.status), nil
}
func (g *Gateway) CancelBulkStop(p Principal, id string) (any, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, e := g.bulkStopLookupLocked(p, id)
	if e != nil {
		return nil, e
	}
	if b.status.State == "prepared" || b.status.State == "running" {
		b.status.CancelRequested = true
	}
	if b.status.State == "prepared" {
		g.finishBulkStopLocked(b, "cancelled", "cancelled")
	}
	if !g.bulkStopReadAllowedLocked(p, b) {
		return struct {
			CancelRequested bool `json:"cancelRequested"`
		}{true}, nil
	}
	return copyBulkStatus(b.status), nil
}
func bulkStopSafeCode(code string) string {
	switch code {
	case "", "idempotency_conflict", "capacity", "storage_limit", "forbidden", "unauthorized", "closed", "cancelled", "deadline", "version_changed", "config_conflict", "approval_binding", "approval_expired", "outcome_unknown", "persistence_uncertain", "interrupted", "recovery_required", "listen_failed", "business_auth_locked", "backend_dns_unavailable", "bulk_stop_halted":
		return code
	default:
		return "bulk_stop_halted"
	}
}

//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"time"
)

func (s *handoffScope) pendingName() string {
	if s.generation == 2 {
		return "pending-certificate-second.json"
	}
	return "pending-certificate.json"
}

func (s *handoffScope) pendingRecord() (handoffRecord, error) {
	return s.namedRecord(s.pendingName())
}

// Caller holds the private guard lock. Only a verified live activation
// can register a pending certificate, never a missing receipt on restart.
func catchUpDeadline(earlier, active, permit time.Time) time.Time {
	if earlier.IsZero() || active.IsZero() || permit.IsZero() {
		return time.Time{}
	}
	return minTime(earlier, minTime(active, permit)).UTC()
}

func readCatchUpDeadline(raw string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, raw)
	return t, err == nil && !t.IsZero() && t.UTC().Format(time.RFC3339Nano) == raw
}

func catchUpOpenAt(raw string, now time.Time) bool {
	t, ok := readCatchUpDeadline(raw)
	return ok && now.Before(t)
}

func (s *handoffScope) storePending(dir *os.File, deadline time.Time) error {
	spent, err := s.record()
	pending, e := s.pendingRecord()
	if err != nil || e != nil || spent.After != "" || deadline.IsZero() {
		return fail("tls_handoff_guard_invalid")
	}
	if pending.After != "" {
		if !pending.Closed && pending.Before == s.cfg.Previous && pending.After == s.cfg.Next && pending.Until == deadline.Format(time.RFC3339Nano) {
			return nil
		}
		return fail("tls_handoff_guard_invalid")
	}
	return s.writeRecord(dir, s.pendingName(), handoffRecord{
		Site: s.cfg.SiteOrigin, Before: s.cfg.Previous, After: s.cfg.Next, Scope: s.recordScope(), Until: deadline.Format(time.RFC3339Nano),
	})
}

func (s *handoffScope) closeExpiredPending(dir *os.File, p handoffRecord) error {
	if p.Closed {
		return nil
	}
	p.Closed = true
	return s.writeRecord(dir, s.pendingName(), p)
}

// Commit the read-only outcome fence and durably consume the pending token
// before the first possible POST. Neither record can reopen an old attempt.
func (s *handoffScope) spendPending(dir *os.File) error {
	pending, err := s.pendingRecord()
	spent, e := s.record()
	if err != nil || e != nil || spent.After != "" || !frontendHex(pending.After, 32) ||
		pending.Before != s.cfg.Previous || pending.After != s.cfg.Next || pending.Closed || !catchUpOpenAt(pending.Until, time.Now()) {
		return fail("tls_handoff_guard_invalid")
	}
	if s.store(dir) != nil || s.guard.Remove(s.pendingName()) != nil || dir.Sync() != nil {
		return fail("tls_handoff_guard_unknown")
	}
	return nil
}

func liveHandoffChain(ctx context.Context, m *ManagementTLS, after string) ([][]byte, error) {
	bad := fail("tls_handoff_candidate")
	m.mu.RLock()
	active, pin, expires := hex.EncodeToString(m.leaf[:]), m.last, m.expiry
	m.mu.RUnlock()
	if active != after || !time.Now().Before(expires) {
		return nil, bad
	}
	raw, err := readLocalPrivateInput(m.source, 96<<10)
	defer clear(raw)
	if err != nil || sha256.Sum256(raw) != pin {
		return nil, bad
	}
	_, key, certs, err := managementTLSMaterial(raw, m.host)
	clear(key)
	if err != nil || len(certs) == 0 || handoffCertSum(certs[0].Raw) != after ||
		ConfirmLoopbackManagementTLS(ctx, m.origin, m.source, after) != nil {
		return nil, bad
	}
	chain := make([][]byte, len(certs))
	for i, c := range certs {
		chain[i] = c.Raw
	}
	return chain, nil
}

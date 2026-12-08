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
func (s *handoffScope) storePending(dir *os.File) error {
	spent, err := s.record()
	pending, e := s.pendingRecord()
	if err != nil || e != nil || spent.After != "" {
		return fail("tls_handoff_guard_invalid")
	}
	if pending.After != "" {
		if pending.Before == s.cfg.Previous && pending.After == s.cfg.Next {
			return nil
		}
		return fail("tls_handoff_guard_invalid")
	}
	return s.storeNamed(dir, s.pendingName())
}

// Commit the read-only outcome fence and durably consume the pending token
// before the first possible POST. Neither record can reopen an old attempt.
func (s *handoffScope) spendPending(dir *os.File) error {
	pending, err := s.pendingRecord()
	spent, e := s.record()
	if err != nil || e != nil || spent.After != "" || !frontendHex(pending.After, 32) ||
		pending.Before != s.cfg.Previous || pending.After != s.cfg.Next {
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

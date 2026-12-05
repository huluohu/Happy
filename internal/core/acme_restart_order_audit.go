package core

import (
	"context"

	"happy.local/happy/internal/acmeissuer"
)

// A reopened renewal vault remains generically read-only. This unexported
// adapter only advances its one pinned status receipt, never the renewal
// branch, key material, or any caller-selected namespace.
type nativeResumedStatusAudit struct {
	order *nativeResumedOrderQuerySigner
}

func (s nativeResumedStatusAudit) Load(ctx context.Context, branch string) ([]byte, error) {
	if s.order == nil || branch != s.order.auditBranch {
		return nil, acmeissuer.ErrDenied
	}
	return s.order.journal.store.Load(ctx, branch)
}

func (s nativeResumedStatusAudit) CompareAndSwap(ctx context.Context, branch, expected string, candidate []byte) error {
	deny := acmeissuer.ErrDenied
	o := s.order
	if o == nil || ctx == nil || ctx.Err() != nil || branch != o.auditBranch || !acmeRecoveryHash(expected) || len(candidate) > 8<<10 {
		return deny
	}
	var next nativeResumedStatusReceipt
	if !acmeRecoveryCanonical(candidate, &next) || next.Version != 1 || next.Approval != o.intentReceipt.Approval {
		return deny
	}
	switch next.Phase {
	case "intent":
		if next.Status != "" || expected != acmeVaultHash(nil) || !o.eligible() {
			return deny
		}
	case "observed":
		if o.certURL != "" && (next.Status != "valid" || o.signatures.Load() != 2) {
			return deny
		}
		switch next.Status {
		case "pending", "processing", "ready", "invalid":
		case "valid":
			rows, err := o.journal.Load(ctx)
			if err != nil || len(rows) < 3 || rows[2].Phase != "finalize-intent" {
				return deny
			}
		default:
			return deny
		}
		if !o.eligible() {
			return deny
		}
	case "unknown":
		if next.Status != "" {
			return deny
		}
	default:
		return deny
	}
	j := o.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	v := j.store.vault
	if j.writer || j.lost || ctx.Err() != nil || v.begin() != nil {
		return deny
	}
	defer v.wg.Done()
	v.mu.Lock()
	defer v.mu.Unlock()
	if j.store.binding != v.binding || j.store.installation != v.header.RecoveryInstallation {
		return deny
	}
	if v.checkStore() != nil {
		v.fence()
		return deny
	}
	p, revision, err := v.recoveryRead()
	defer clearACMERecovery(&p)
	if err != nil {
		v.fence()
		return deny
	}
	current := p.Branches[branch]
	if acmeVaultHash(p.Branches[j.branch]) != j.head || acmeVaultHash(current) != expected ||
		revision == ^uint64(0) || len(p.Branches) >= 64 && len(current) == 0 || acmeIssueReadLive(ctx, v) != nil {
		return deny
	}
	if next.Phase == "intent" {
		if len(current) != 0 {
			return deny
		}
	} else {
		var previous nativeResumedStatusReceipt
		if !acmeRecoveryCanonical(current, &previous) || previous.Version != 1 || previous.Approval != next.Approval ||
			(previous.Phase != "intent" && (next.Phase != "unknown" || previous.Phase != "observed")) {
			return deny
		}
	}
	p.Branches[branch] = append([]byte(nil), candidate...)
	raw, err := v.recoveryEncrypt(p, revision+1)
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return deny
	}
	if v.recoveryCommit(raw) != nil || acmeIssueReadLive(ctx, v) != nil {
		v.fence()
		return acmeissuer.ErrUnknown
	}
	if next.Phase == "intent" {
		o.intentCommitted.Store(true)
	}
	return nil
}

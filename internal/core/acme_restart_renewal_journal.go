package core

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"

	"happy.local/happy/internal/acmeissuer"
)

type restartRenewalSeal struct {
	Version                    int
	OriginSHA256, IntentSHA256 string
	Approval                   acmeissuer.RenewalResumeApproval
}
type restartRenewalEnvelope struct {
	Binding restartRenewalSeal
	Records []acmeissuer.Record
}

// acmeRestartRenewalJournal is a one-attempt durable journal, not signer
// permission. It uses separately enrolled storage; the earlier issuance
// namespace never gets a new branch or a writer. Opening an existing attempt
// does not grant another write lease.
type acmeRestartRenewalJournal struct {
	mu                           sync.Mutex
	store                        *ACMEVaultRecoveryStore
	seal                         restartRenewalSeal
	origin, priorOrder, nonceURL string
	accountURL                   string
	earlierOrder                 string
	branch, head                 string
	writer, lost                 bool
	nativeWrite                  *nativeRenewalWriteAdmission
}

func (*acmeRestartRenewalJournal) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private ACME restarted renewal journal]")
}

func openRestartACMERenewalJournal(ctx context.Context, prior *ACMEIssueLedger, next *ACMEVaultRecoveryStore, a acmeissuer.RenewalResumeApproval) (*acmeRestartRenewalJournal, error) {
	bad := fail("acme_restart_renewal_binding")
	if ctx == nil || ctx.Err() != nil || prior == nil || next == nil || next.vault == nil ||
		!acmeRecoveryHash(a.HistorySHA256) || !acmeRecoveryHash(a.PreviousFingerprint) ||
		!acmeRecoveryHash(a.NextLeafSPKI) || !acmeRecoveryToken(a.PreviousID) || !acmeRecoveryToken(a.ID) ||
		a.PreviousID == a.ID || !acmeRecoveryToken(a.Binding.Session) {
		return nil, bad
	}
	next.vault.mu.Lock()
	nextVaultID := next.vault.header.ID
	next.vault.mu.Unlock()
	v, e := prior.acquire(ctx)
	if e != nil {
		return nil, bad
	}
	p, _, env, h, result, e := prior.snapshot(v)
	owner := env.Origin.Owner
	previous := env.Origin.Intent
	oldOrder, account := "", ""
	for _, step := range h.Steps {
		switch step.Phase {
		case "order-observed":
			oldOrder = step.OrderURL
		case "account-observed":
			account = step.KID
		}
	}
	valid := e == nil && oldOrder != "" && account != "" && result != nil && acmeIssuePhase(h) == "issued" &&
		acmeIssueReadLive(ctx, v) == nil && v.checkStore() == nil &&
		env.HistorySHA256 == a.HistorySHA256 && previous.Purpose == "issue" &&
		result.Fingerprint == a.PreviousFingerprint && previous.ID == a.PreviousID &&
		a.Binding.Owner == owner.OwnerID && a.Binding.Revision > previous.Binding.Revision &&
		next.binding == (ACMEVaultBinding{Owner: owner.OwnerID, Epoch: owner.Epoch}) &&
		nextVaultID != owner.Vault && next.installation != owner.Installation &&
		a.NextLeafSPKI != previous.AccountSPKI && ctx.Err() == nil
	clearACMERecovery(&p)
	prior.release(v)
	if !valid {
		return nil, bad
	}
	intent := previous
	intent.ID, intent.Purpose, intent.Binding = a.ID, "renew", a.Binding
	intent.LeafSPKI, intent.PreviousFingerprint = a.NextLeafSPKI, a.PreviousFingerprint
	seal := restartRenewalSeal{Version: 1, OriginSHA256: acmeManagementHash(env.Origin), IntentSHA256: acmeManagementHash(intent), Approval: a}
	// Namespace by the immovable original issuance, not the fresh attempt ID.
	// A caller may not invent a different approval to evade a consumed attempt.
	branch := "restart-renewal-v1-" + seal.OriginSHA256
	j := &acmeRestartRenewalJournal{store: next, seal: seal, origin: intent.DirectoryURL, priorOrder: oldOrder,
		nonceURL: env.Origin.NonceURL, accountURL: account, branch: branch}
	raw, _, err := j.read(ctx)
	if err != nil {
		return nil, err
	}
	j.head, j.writer = acmeVaultHash(raw), len(raw) == 0
	return j, nil
}

func (j *acmeRestartRenewalJournal) read(ctx context.Context) ([]byte, []acmeissuer.Record, error) {
	raw, e := j.store.Load(ctx, j.branch)
	if e != nil || len(raw) == 0 {
		return raw, nil, e
	}
	var body restartRenewalEnvelope
	if !acmeRecoveryCanonical(raw, &body) || body.Binding != j.seal || !j.valid(body.Records) {
		return nil, nil, fail("acme_restart_renewal_journal_invalid")
	}
	return raw, body.Records, nil
}

func (j *acmeRestartRenewalJournal) Load(ctx context.Context) ([]acmeissuer.Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	raw, rows, err := j.read(ctx)
	if err != nil || j.lost || acmeVaultHash(raw) != j.head {
		j.lost = true
		return nil, fail("acme_restart_renewal_journal_changed")
	}
	return rows, nil
}

func (j *acmeRestartRenewalJournal) Save(ctx context.Context, row acmeissuer.Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.writer || j.lost {
		return fail("acme_restart_renewal_write_denied")
	}
	// Older observed checkpoints remain readable for offline delivery of an
	// already issued chain, but no new writer may omit the fixed order roles.
	if row.Phase == "order-observed" && row.OrderBinding == "" {
		return fail("acme_restart_renewal_journal_invalid")
	}
	raw, rows, err := j.read(ctx)
	if err != nil || acmeVaultHash(raw) != j.head {
		j.lost = true
		return fail("acme_restart_renewal_journal_changed")
	}
	rows = append(rows, row)
	if !j.valid(rows) {
		return fail("acme_restart_renewal_journal_invalid")
	}
	body, err := json.Marshal(restartRenewalEnvelope{Binding: j.seal, Records: rows})
	if err != nil || len(body) > 256<<10 {
		return fail("acme_restart_renewal_journal_invalid")
	}
	if err = j.store.compareAndSwap(ctx, j.branch, j.head, body, j.nativeWrite); err != nil {
		j.lost = true
		return fail("acme_restart_renewal_commit_unknown")
	}
	j.head = acmeVaultHash(body)
	return nil
}

func (j *acmeRestartRenewalJournal) valid(rows []acmeissuer.Record) bool {
	if len(rows) == 0 || len(rows) > 5 {
		return false
	}
	a := j.seal.Approval
	previous := ""
	knownOrder := ""
	for _, row := range rows {
		if row.Binding != a.Binding || row.ID != a.ID || row.IntentSHA256 != j.seal.IntentSHA256 ||
			row.Phase != "order-observed" && row.OrderBinding != "" ||
			(row.OrderURL != "" && (row.OrderURL == j.priorOrder || row.OrderURL == j.earlierOrder || row.OrderURL == j.nonceURL || !restartRenewalOrderURL(j.origin, row.OrderURL))) {
			return false
		}
		noCert := row.Fingerprint == "" && row.RenewalChain == ""
		switch row.Phase {
		case "intent":
			if previous != "" || row.OrderURL != "" || !noCert {
				return false
			}
		case "order-observed":
			if previous != "intent" || row.OrderURL == "" || !noCert {
				return false
			}
			if row.OrderBinding != "" {
				b, ok := acmeissuer.DecodeResumedOrderBinding(row.OrderBinding)
				if !ok || !b.ValidFor(j.origin, row.OrderURL) || b.AccountURL != j.accountURL ||
					b.FinalizeURL == j.nonceURL || b.AuthorizationURL == j.nonceURL ||
					b.FinalizeURL == j.priorOrder || b.AuthorizationURL == j.priorOrder ||
					b.FinalizeURL == j.earlierOrder || b.AuthorizationURL == j.earlierOrder {
					return false
				}
			}
			knownOrder = row.OrderURL
		case "finalize-intent":
			if previous != "order-observed" || row.OrderURL != knownOrder || !noCert {
				return false
			}
		case "failed":
			if previous != "intent" || row.OrderURL != "" || !noCert {
				return false
			}
		case "unknown":
			if !noCert || previous != "intent" &&
				((previous != "order-observed" && previous != "finalize-intent" && previous != "issued") || row.OrderURL != knownOrder) {
				return false
			}
		case "issued":
			if previous != "order-observed" && previous != "finalize-intent" || row.OrderURL != knownOrder || !acmeRecoveryHash(row.Fingerprint) ||
				row.Fingerprint == a.PreviousFingerprint || !restartRenewalChainSeal(row.RenewalChain, row.Fingerprint, a.NextLeafSPKI) {
				return false
			}
		default:
			return false
		}
		previous = row.Phase
	}
	return true
}

func restartRenewalChainSeal(raw, leafHash, keyHash string) bool {
	var chain [][]byte
	if len(raw) == 0 || len(raw) > 86<<10 || !acmeRecoveryCanonical([]byte(raw), &chain) || len(chain) == 0 || len(chain) > 5 {
		return false
	}
	for _, der := range chain {
		if len(der) == 0 || len(der) > 16<<10 {
			return false
		}
	}
	leaf, err := x509.ParseCertificate(chain[0])
	return err == nil && acmeVaultHash(leaf.Raw) == leafHash && acmeVaultHash(leaf.RawSubjectPublicKeyInfo) == keyHash
}

func restartRenewalOrderURL(origin, candidate string) bool {
	base, e := url.Parse(origin)
	u, err := url.Parse(candidate)
	return e == nil && err == nil && len(candidate) <= 2048 && candidate != origin && u.Scheme == "https" &&
		u.Host == base.Host && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		u.RawPath == "" && strings.HasPrefix(u.Path, strings.TrimSuffix(base.Path, "directory")) &&
		!strings.Contains(u.Path, "..") && !strings.Contains(u.Path, "//")
}

package core

import (
	"context"
	"encoding/json"
	"sync"

	"happy.local/happy/internal/acmeissuer"
)

// The original and its one replacement share a sealed, append-only branch.
// A new handle for a populated branch is a reader, never a resumed issuer.
type acmeRenewalJournalBinding struct {
	Binding            acmeissuer.Binding
	FirstID, RenewalID string
}
type acmeRenewalJournalEnvelope struct {
	Version   int
	Selection acmeRenewalJournalBinding
	Records   []acmeissuer.Record
}
type acmeRenewalJournal struct {
	mu           sync.Mutex
	store        *ACMEVaultRecoveryStore
	selection    acmeRenewalJournalBinding
	branch, head string
	writer, lost bool
}

func openACMERenewalJournal(ctx context.Context, store *ACMEVaultRecoveryStore, selection acmeRenewalJournalBinding) (*acmeRenewalJournal, error) {
	if store == nil || store.vault == nil || selection.Binding.Owner != store.binding.Owner ||
		!acmeRecoveryToken(selection.Binding.Session) || selection.Binding.Revision == 0 ||
		!acmeRecoveryToken(selection.FirstID) || !acmeRecoveryToken(selection.RenewalID) || selection.FirstID == selection.RenewalID {
		return nil, fail("acme_renewal_journal_binding")
	}
	j := &acmeRenewalJournal{store: store, selection: selection, branch: "acme-renewal-v1-" + acmeManagementHash(selection)}
	raw, _, e := j.read(ctx)
	if e != nil {
		return nil, e
	}
	j.head, j.writer = acmeVaultHash(raw), len(raw) == 0
	return j, nil
}

func (j *acmeRenewalJournal) read(ctx context.Context) ([]byte, []acmeissuer.Record, error) {
	raw, e := j.store.Load(ctx, j.branch)
	if e != nil || len(raw) == 0 {
		return raw, nil, e
	}
	var body acmeRenewalJournalEnvelope
	if !acmeRecoveryCanonical(raw, &body) || body.Version != 1 || body.Selection != j.selection ||
		len(body.Records) == 0 || !validACMERenewalJournal(j.selection, body.Records) {
		return nil, nil, fail("acme_renewal_journal_invalid")
	}
	return raw, body.Records, nil
}

func (j *acmeRenewalJournal) Load(ctx context.Context) ([]acmeissuer.Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	raw, records, e := j.read(ctx)
	if e != nil || j.lost || acmeVaultHash(raw) != j.head {
		j.lost = true
		return nil, fail("acme_renewal_journal_changed")
	}
	return records, nil
}

func (j *acmeRenewalJournal) Save(ctx context.Context, record acmeissuer.Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.writer || j.lost {
		return fail("acme_renewal_journal_write_denied")
	}
	raw, records, e := j.read(ctx)
	if e != nil || acmeVaultHash(raw) != j.head {
		j.lost = true
		return fail("acme_renewal_journal_changed")
	}
	records = append(records, record)
	if !validACMERenewalJournal(j.selection, records) {
		return fail("acme_renewal_journal_invalid")
	}
	body, e := json.Marshal(acmeRenewalJournalEnvelope{Version: 1, Selection: j.selection, Records: records})
	if e != nil || len(body) > 256<<10 {
		return fail("acme_renewal_journal_invalid")
	}
	if e = j.store.CompareAndSwap(ctx, j.branch, j.head, body); e != nil {
		j.lost = true
		return fail("acme_renewal_journal_commit_unknown")
	}
	j.head = acmeVaultHash(body)
	return nil
}

func validACMERenewalJournal(selection acmeRenewalJournalBinding, records []acmeissuer.Record) bool {
	if len(records) > 5 {
		return false
	}
	var last acmeissuer.Record
	for n, row := range records {
		if row.Binding != selection.Binding || row.OrderBinding != "" || !acmeRecoveryHash(row.IntentSHA256) || len(row.OrderURL) > 2048 || len(row.RenewalChain) > 86<<10 {
			return false
		}
		switch row.Phase {
		case "intent":
			if row.Fingerprint != "" || row.OrderURL != "" || row.RenewalChain != "" ||
				!(n == 0 && row.ID == selection.FirstID ||
					n == 2 && last.ID == selection.FirstID && last.Phase == "issued" && row.ID == selection.RenewalID) {
				return false
			}
		case "issued":
			if last.Phase != "intent" || row.ID != last.ID || row.IntentSHA256 != last.IntentSHA256 ||
				row.OrderURL == "" || !acmeRecoveryHash(row.Fingerprint) ||
				(row.ID == selection.RenewalID) != (row.RenewalChain != "") {
				return false
			}
		case "failed", "unknown":
			// If authority is lost just after a durable issued write, the
			// subsequent unknown record must also be durable and fence reuse.
			if row.ID != last.ID || row.IntentSHA256 != last.IntentSHA256 || row.Fingerprint != "" || row.RenewalChain != "" ||
				!(last.Phase == "intent" || last.Phase == "issued" && row.Phase == "unknown" && last.OrderURL == row.OrderURL) {
				return false
			}
		default:
			return false
		}
		last = row
	}
	return true
}

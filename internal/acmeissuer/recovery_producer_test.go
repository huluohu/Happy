package acmeissuer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type ownedHistoryDisk struct {
	mu              *sync.Mutex
	dir             string
	failAfterPhase  string
	failBranchPhase string
}

func (s *ownedHistoryDisk) Load(_ context.Context, branch string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, e := os.ReadFile(filepath.Join(s.dir, branch))
	if os.IsNotExist(e) {
		return nil, nil
	}
	return b, e
}
func (s *ownedHistoryDisk) CompareAndSwap(_ context.Context, branch, hash string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, branch)
	old, e := os.ReadFile(path)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if recoveryHash(old) != hash {
		return ErrUnknown
	}
	f, e := os.CreateTemp(s.dir, "checkpoint-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e == nil {
		e = os.Rename(f.Name(), path)
	}
	if e == nil {
		d, de := os.Open(s.dir)
		if de != nil {
			return de
		}
		e = d.Sync()
		d.Close()
	}
	if e != nil {
		return e
	}
	var branchRecord recoveryBranchRecord
	_ = json.Unmarshal(b, &branchRecord)
	if s.failBranchPhase != "" && branchRecord.Phase == s.failBranchPhase {
		return ErrUnknown
	}
	var h RecoveryHistory
	_ = json.Unmarshal(b, &h)
	if len(h.Steps) > 0 && h.Steps[len(h.Steps)-1].Phase == s.failAfterPhase {
		return ErrUnknown
	}
	return nil
}

type approveRecoveryOrigin struct{}

func (approveRecoveryOrigin) CheckRecoveryOrigin(_ context.Context, _ RecoveryOrigin) error {
	return nil
}
func originForRequest(t *testing.T, o Options, r Request) RecoveryOrigin {
	t.Helper()
	s := recoverySeed()
	a, _ := publicKey(o.AccountKey)
	l, _ := publicKey(r.LeafKey)
	ah, lh := sha256.Sum256(a), sha256.Sum256(l)
	s.Owner.OwnerID = r.Binding.Owner
	s.NonceURL = strings.TrimSuffix(o.DirectoryURL, "directory") + "nonce"
	s.Intent = Intent{Purpose: "issue", ID: r.ID, Binding: r.Binding, Names: r.Names, DirectoryURL: o.DirectoryURL, Address: o.Address, TermsURL: o.TermsURL, AccountSPKI: hex.EncodeToString(ah[:]), LeafSPKI: hex.EncodeToString(lh[:])}
	return s
}
func TestRecoveryHistoryProducedByActualNewIssuance(t *testing.T) {
	for _, fail := range []string{"", "account-observed", "order-observed", "finalize-intent"} {
		t.Run(fail, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			r := Request{ID: "owned-recorded", Binding: Binding{Owner: "owner", Session: "session", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
			s := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir(), failAfterPhase: fail}
			origin := originForRequest(t, o, r)
			origin.TransportCertificates = [][]byte{f.server.Certificate().Raw}
			origin.IssuerCertificates = [][]byte{f.root.Raw}
			tr, _ := json.Marshal(origin.TransportCertificates)
			ir, _ := json.Marshal(origin.IssuerCertificates)
			origin.TransportTrust = recoveryHash(tr)
			origin.IssuerTrust = recoveryHash(ir)
			result, e := c.IssueRecorded(context.Background(), r, origin, s, approveRecoveryOrigin{})
			if fail == "" {
				if e != nil || len(result.Chain) != 2 {
					t.Fatal(e)
				}
			} else if e == nil || len(result.Chain) != 0 {
				t.Fatal("lost ACK published", e)
			}
			reopened := &ownedHistoryDisk{mu: s.mu, dir: s.dir}
			raw, e := reopened.Load(context.Background(), r.ID)
			if e != nil {
				t.Fatal(e)
			}
			var h RecoveryHistory
			if json.Unmarshal(raw, &h) != nil || validateRecoveryHistory(h) != nil {
				t.Fatal("invalid durable history")
			}
			phase := h.Steps[len(h.Steps)-1].Phase
			if fail != "" && phase != fail {
				t.Fatalf("uncertain acknowledged bytes replaced: %s", phase)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if fail == "account-observed" && f.orders != 0 {
				t.Fatal("new order after failed account checkpoint")
			}
			if (fail == "order-observed" || fail == "finalize-intent") && f.finalizePosts != 0 {
				t.Fatal("finalize after failed checkpoint")
			}
			if fail == "" && phase != "issued" {
				t.Fatal(phase)
			}
		})
	}
}
func TestRecoveryRecorderInitialUncertainWriteFencesIssuer(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	r := Request{ID: "first-history", Binding: Binding{Owner: "owner", Session: "s", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	origin := originForRequest(t, o, r)
	origin.TransportCertificates = [][]byte{f.server.Certificate().Raw}
	origin.IssuerCertificates = [][]byte{f.root.Raw}
	a, _ := json.Marshal(origin.TransportCertificates)
	z, _ := json.Marshal(origin.IssuerCertificates)
	origin.TransportTrust = recoveryHash(a)
	origin.IssuerTrust = recoveryHash(z)
	s := &historyMemory{data: map[string][]byte{}, after: true}
	if _, e = c.IssueRecorded(context.Background(), r, origin, s, approveRecoveryOrigin{}); e == nil {
		t.Fatal("initial lost ACK accepted")
	}
	r.ID = "next-history"
	if out, e := c.Issue(context.Background(), r); e == nil || len(out.Chain) > 0 {
		t.Fatal("uncertain history bypassed via unrecorded Issue")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != 0 {
		t.Fatal("issuer dispatched after history uncertainty")
	}
}

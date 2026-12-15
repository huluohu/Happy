package acmeissuer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
)

// The real durable fixture commits its checkpoint before revocation is made
// visible. A fresh admission check must still precede the following CA effect.
type independentRevokeAfterCheckpoint struct {
	RecoveryStore
	phase     string
	authority *allowAuthority
}

func (s independentRevokeAfterCheckpoint) CompareAndSwap(ctx context.Context, branch, head string, raw []byte) error {
	if e := s.RecoveryStore.CompareAndSwap(ctx, branch, head, raw); e != nil {
		return e
	}
	var h RecoveryHistory
	if json.Unmarshal(raw, &h) == nil && len(h.Steps) > 0 && h.Steps[len(h.Steps)-1].Phase == s.phase {
		s.authority.mu.Lock()
		s.authority.deny = true
		s.authority.mu.Unlock()
	}
	return nil
}
func TestIndependentRecoveryProducerAdmissionAfterCheckpoint(t *testing.T) {
	for _, phase := range []string{"account-intent", "finalize-intent"} {
		t.Run(phase, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			authority := &allowAuthority{}
			o := options(t, f, b, authority, &memoryJournal{})
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			request := Request{ID: "independent-recorded", Binding: Binding{Owner: "owner", Session: "s", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
			origin := originForRequest(t, o, request)
			origin.TransportCertificates = [][]byte{f.server.Certificate().Raw}
			origin.IssuerCertificates = [][]byte{f.root.Raw}
			tr, _ := json.Marshal(origin.TransportCertificates)
			ir, _ := json.Marshal(origin.IssuerCertificates)
			origin.TransportTrust = recoveryHash(tr)
			origin.IssuerTrust = recoveryHash(ir)
			disk := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}
			store := independentRevokeAfterCheckpoint{disk, phase, authority}
			result, e := c.IssueRecorded(context.Background(), request, origin, store, approveRecoveryOrigin{})
			if e == nil || len(result.Chain) != 0 {
				t.Fatal("revoked operation published", e)
			}
			f.mu.Lock()
			posts, finalize := f.posts, f.finalizePosts
			f.mu.Unlock()
			t.Logf("phase=%s signedPOSTs=%d finalizePOSTs=%d", phase, posts, finalize)
			if phase == "account-intent" && posts != 0 {
				t.Fatal("account POST dispatched after checkpoint revoked authority")
			}
			if phase == "finalize-intent" && finalize != 0 {
				t.Fatal("finalize POST dispatched after checkpoint revoked authority")
			}
		})
	}
}
func TestIndependentRecoveryDirectoryForbiddenRoleAlias(t *testing.T) {
	for _, field := range []string{"newOrder", "newAccount"} {
		t.Run(field, func(t *testing.T) {
			f, o, _, store, approval := makeRecordedUnknown(t)
			original := f.server.Config.Handler
			f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				if q.Method == http.MethodGet && q.URL.Path == "/acme/directory" {
					doc := map[string]string{"newNonce": f.url("nonce"), "newAccount": f.url("new-account"), "newOrder": f.url("new-order")}
					doc[field] = approval.OrderURL
					w.Header().Set("Content-Type", "application/json")
					json.NewEncoder(w).Encode(doc)
					return
				}
				original.ServeHTTP(w, q)
			})
			reader, e := OpenRecoveryReader(context.Background(), RecoveryReadOptions{Store: store, AccountKey: o.AccountKey, Authority: &recoveryAllow{}, Approval: approval, Timeout: o.Timeout, MaxRequests: 8})
			if e != nil {
				t.Fatal(e)
			}
			defer reader.Close()
			f.mu.Lock()
			before := f.posts
			f.mu.Unlock()
			result, e := reader.Inspect(context.Background())
			f.mu.Lock()
			delta := f.posts - before
			f.mu.Unlock()
			t.Logf("declaredRole=%s signedPOSTs=%d status=%q err=%v", field, delta, result.Status, e)
			if e == nil || result.Status != "" || delta != 0 {
				t.Fatal("directory mutating role alias authorized an original-order POST")
			}
		})
	}
}

type independentDurableAckLostJournal struct {
	disk *ownedHistoryDisk
	lost bool
}

func (j *independentDurableAckLostJournal) Load(ctx context.Context) ([]Record, error) {
	raw, e := j.disk.Load(ctx, "original-journal")
	if e != nil || len(raw) == 0 {
		return nil, e
	}
	var records []Record
	e = json.Unmarshal(raw, &records)
	return records, e
}
func (j *independentDurableAckLostJournal) Save(ctx context.Context, record Record) error {
	raw, e := j.disk.Load(ctx, "original-journal")
	if e != nil {
		return e
	}
	var records []Record
	if len(raw) > 0 && json.Unmarshal(raw, &records) != nil {
		return ErrUnknown
	}
	records = append(records, record)
	next, _ := json.Marshal(records)
	if e = j.disk.CompareAndSwap(ctx, "original-journal", recoveryHash(raw), next); e != nil {
		return e
	}
	if !j.lost {
		j.lost = true
		return ErrUnknown
	}
	return nil
}
func TestIndependentRecoveryInitialOriginalJournalACKLossFencesIssuer(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	journal := &independentDurableAckLostJournal{disk: &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}}
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	o.Journal = journal
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	request := Request{ID: "journal-unknown", Binding: Binding{Owner: "owner", Session: "s", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	origin := originForRequest(t, o, request)
	origin.TransportCertificates = [][]byte{f.server.Certificate().Raw}
	origin.IssuerCertificates = [][]byte{f.root.Raw}
	tr, _ := json.Marshal(origin.TransportCertificates)
	ir, _ := json.Marshal(origin.IssuerCertificates)
	origin.TransportTrust = recoveryHash(tr)
	origin.IssuerTrust = recoveryHash(ir)
	_, firstErr := c.IssueRecorded(context.Background(), request, origin, &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}, approveRecoveryOrigin{})
	reopened := &independentDurableAckLostJournal{disk: &ownedHistoryDisk{mu: journal.disk.mu, dir: journal.disk.dir}}
	records, e := reopened.Load(context.Background())
	if e != nil || len(records) != 1 || records[0].ID != request.ID || records[0].Phase != "intent" {
		t.Fatal("after-write journal fixture did not persist original intent", e)
	}
	if !errors.Is(firstErr, ErrUnknown) {
		t.Errorf("uncertain original-journal result=%v, want unknown", firstErr)
	}
	request.ID = "journal-replacement"
	result, secondErr := c.Issue(context.Background(), request)
	f.mu.Lock()
	posts := f.posts
	f.mu.Unlock()
	t.Logf("firstError=%v replacementError=%v replacementChain=%d signedPOSTs=%d", firstErr, secondErr, len(result.Chain), posts)
	if secondErr == nil || len(result.Chain) != 0 || posts != 0 {
		t.Fatal("uncertain original journal bypassed through unrecorded replacement Issue")
	}
}

package acmeissuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type testRestartJournal struct {
	store          *ownedHistoryDisk
	refuseFinalize bool
}
type testRestartEnvelope struct{ Records []Record }

func (j testRestartJournal) Load(ctx context.Context) ([]Record, error) {
	raw, err := j.store.Load(ctx, "new-renewal")
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var stored testRestartEnvelope
	if !recoveryCanonical(raw, &stored) {
		return nil, ErrUnknown
	}
	return stored.Records, nil
}

func (j testRestartJournal) Save(ctx context.Context, r Record) error {
	if j.refuseFinalize && r.Phase == "finalize-intent" {
		return ErrUnknown
	}
	raw, err := j.store.Load(ctx, "new-renewal")
	if err != nil {
		return err
	}
	var stored testRestartEnvelope
	if len(raw) > 0 && !recoveryCanonical(raw, &stored) {
		return ErrUnknown
	}
	rows := stored.Records
	if len(rows) == 0 && r.Phase != "intent" || len(rows) > 0 &&
		((rows[len(rows)-1].Phase != "intent" && rows[len(rows)-1].Phase != "order-observed" && rows[len(rows)-1].Phase != "finalize-intent") || r.ID != rows[0].ID || r.Phase == "intent") {
		return ErrUnknown
	}
	last, _ := json.Marshal(testRestartEnvelope{append(rows, r)})
	return j.store.CompareAndSwap(ctx, "new-renewal", recoveryHash(raw), last)
}

func TestRestartedRenewalUsesSealedPriorAccountAndOneNewOrder(t *testing.T) {
	for _, label := range []string{"due", "early", "changed-history", "mismatched-leaf", "wrong-account", "swapped-nonce", "old-order-uri", "reused-auth", "approved-reuse", "reuse-no-expiry", "reuse-expired", "reuse-other-url", "reuse-not-approved", "reuse-too-short", "journal-refuses-finalize", "held-finalize", "recover-valid", "recover-wrong-key", "recover-wrong-url", "recover-role-overlap", "unknown-order"} {
		t.Run(label, func(t *testing.T) {
			ctx := t.Context()
			firstBroker := NewBroker()
			f := fixture(t, firstBroker)
			f.firstLifetime = 85 * time.Second
			f.distinctOrders = label != "old-order-uri"
			if label == "early" {
				f.firstLifetime = time.Hour
			}
			o := options(t, f, firstBroker, &allowAuthority{}, &memoryJournal{})
			start, err := New(o)
			if err != nil {
				t.Fatal(err)
			}
			defer start.Close()
			issued := Request{ID: "existing-issue", Binding: Binding{"owner", "earlier-session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
			registered := originForRequest(t, o, issued)
			registered.TransportCertificates = [][]byte{f.server.Certificate().Raw}
			registered.IssuerCertificates = [][]byte{f.root.Raw}
			tr, _ := json.Marshal(registered.TransportCertificates)
			ir, _ := json.Marshal(registered.IssuerCertificates)
			registered.TransportTrust, registered.IssuerTrust = recoveryHash(tr), recoveryHash(ir)
			oldStore := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}
			old, err := start.IssueRecorded(ctx, issued, registered, oldStore, approveRecoveryOrigin{})
			if err != nil {
				t.Fatal(err)
			}
			start.Close()
			f.challenge.Close()
			newBroker := NewBroker()
			f.mu.Lock()
			f.challenge = httptest.NewServer(newBroker)
			f.mu.Unlock()
			t.Cleanup(f.challenge.Close)
			frozen, e := oldStore.Load(ctx, issued.ID)
			if e != nil || len(frozen) == 0 {
				t.Fatal("no original ordered history", e)
			}
			j := testRestartJournal{store: &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}, refuseFinalize: label == "journal-refuses-finalize"}
			next := Request{ID: "new-renewal", Binding: Binding{"owner", "new-session", 2}, Names: []string{"owned.test"}, PreviousFingerprint: old.Fingerprint, LeafKey: key(t)}
			spki, _ := publicKey(next.LeafKey)
			a := RenewalResumeApproval{PreviousID: issued.ID, HistorySHA256: recoveryHash(frozen), PreviousFingerprint: old.Fingerprint,
				ID: next.ID, Binding: next.Binding, NextLeafSPKI: recoveryHash(spki)}
			approvedReuse := label == "approved-reuse" || strings.HasPrefix(label, "reuse-")
			if approvedReuse && label != "reuse-not-approved" {
				a.AllowPriorValidAuthorization = true
			}
			gate := &ownedEffectGate{}
			o.Broker, o.Journal, o.EffectGate = newBroker, j, gate
			o.Authority = &allowAuthority{inspect: func(i Intent) bool {
				return i.Purpose == "renew" && i.ID == a.ID && i.Binding == a.Binding && i.PreviousFingerprint == a.PreviousFingerprint && i.LeafSPKI == a.NextLeafSPKI
			}}
			if label == "mismatched-leaf" {
				a.PreviousFingerprint = recoveryHash([]byte("other leaf"))
			}
			if label == "wrong-account" {
				o.AccountKey = key(t)
			}
			if label == "held-finalize" || strings.HasPrefix(label, "recover-") {
				o.Timeout = 2 * time.Second
				f.mu.Lock()
				f.holdFinalize = true
				if label == "recover-wrong-key" {
					f.badCert = "spki"
				}
				f.mu.Unlock()
			}
			resumed, err := NewResumedRenewal(ctx, o, oldStore, old.Chain, a)
			if label == "mismatched-leaf" || label == "wrong-account" {
				if err == nil {
					t.Fatal("changed old certification/account proof was admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resumed.Close()
			snapshot := func() [4]int {
				f.mu.Lock()
				defer f.mu.Unlock()
				return [4]int{f.n, f.orders, f.checks, f.finalizePosts}
			}
			before := snapshot()
			if _, err = resumed.Issue(ctx, next); !errors.Is(err, ErrDenied) {
				t.Fatal("generic Issue bypassed due gate", err)
			}
			tampered := next
			tampered.LeafKey = key(t)
			if _, err = resumed.RenewWhenDue(ctx, tampered); label != "early" && !errors.Is(err, ErrDenied) {
				t.Fatal("different key bypassed approval", err)
			}
			if snapshot() != before {
				t.Fatal("unapproved request contacted the issuer")
			}
			if label == "changed-history" {
				if e := oldStore.CompareAndSwap(ctx, issued.ID, recoveryHash(frozen), []byte("{}")); e != nil {
					t.Fatal(e)
				}
			}
			if label == "reused-auth" {
				f.mu.Lock()
				f.reusedAuthorization = true
				f.mu.Unlock()
			}
			if approvedReuse {
				f.mu.Lock()
				f.reusedAuthorization = true
				f.reusePriorURL = label != "reuse-other-url"
				f.reuseExpires = time.Hour
				if label == "reuse-no-expiry" {
					f.reuseExpires = 0
				}
				if label == "reuse-expired" {
					f.reuseExpires = -time.Second
				}
				if label == "reuse-too-short" {
					f.reuseExpires = time.Second
				}
				f.mu.Unlock()
			}
			if label == "unknown-order" || label == "swapped-nonce" {
				f.mu.Lock()
				if label == "unknown-order" {
					f.orderStatus = 500
				} else {
					shape, _ := json.Marshal(map[string]string{"newNonce": f.url("another-nonce"), "newAccount": f.url("new-account"), "newOrder": f.url("new-order")})
					f.directoryRaw = string(shape)
				}
				f.mu.Unlock()
			}
			proven, err := resumed.RenewVerifiedWhenDue(ctx, next)
			out, accepted := proven.ReplacementFor(old.Fingerprint)
			if label == "early" || label == "changed-history" {
				if err == nil || accepted || snapshot() != before {
					t.Fatal("immutable/due fence allowed a request", err)
				}
				rows, e := j.Load(ctx)
				if e != nil || len(rows) != 0 {
					t.Fatal("performed a premature journal write", e, rows)
				}
				return
			}
			rows, e := j.Load(ctx)
			after := snapshot()
			if label == "swapped-nonce" {
				if err == nil || accepted || after[0] != before[0]+1 || after[1] != before[1] || e != nil || len(rows) != 2 || rows[1].Phase != "failed" {
					t.Fatal("unexpected nonce contacted or accepted", err, before, after, rows)
				}
				return
			}
			if strings.HasPrefix(label, "reuse-") {
				if !errors.Is(err, ErrUnknown) || accepted || after[1] != before[1]+1 || after[2] != before[2] || after[3] != before[3] || e != nil || len(rows) != 3 || rows[2].Phase != "unknown" {
					t.Fatalf("invalid reuse progressed: %v %v %v", err, before, after)
				}
				return
			}
			if label == "old-order-uri" || label == "reused-auth" {
				want := 2
				if label == "reused-auth" {
					want = 3
				}
				if !errors.Is(err, ErrUnknown) || accepted || after[1] != before[1]+1 || after[2] != before[2] || after[3] != before[3] ||
					e != nil || len(rows) != want || rows[want-1].Phase != "unknown" ||
					want == 3 && (rows[1].Phase != "order-observed" || rows[1].OrderURL != f.url("order/2")) {
					t.Fatal("stale proof reached challenge/finalize or lost observed order", err, before, after, rows)
				}
				if label == "reused-auth" {
					pin, _ := json.Marshal(rows)
					audit := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}
					approval := ResumedOrderReadApproval{ID: "read-once", Renewal: a, JournalSHA256: recoveryHash(pin)}
					options := ResumedOrderReadOptions{Predecessor: oldStore, Journal: j, Audit: audit, AccountKey: o.AccountKey,
						Approval: approval, Authority: approvedResumedRead{approval}, Timeout: 3 * time.Second}
					bad := options
					bad.Approval.JournalSHA256 = recoveryHash([]byte("different checkpoint"))
					bad.Authority = approvedResumedRead{bad.Approval}
					if _, err := OpenResumedOrderReader(ctx, bad); err == nil || snapshot() != after {
						t.Fatal("substituted journal checkpoint allowed a request")
					}
					f.mu.Lock()
					postsBefore, certBefore := f.posts, f.certGets
					f.mu.Unlock()
					reader, err := OpenResumedOrderReader(ctx, options)
					if err != nil || snapshot() != after {
						t.Fatal("read-only setup unexpectedly contacted the CA", err)
					}
					defer reader.Close()
					observation, err := reader.Inspect(ctx)
					if err != nil || observation.Status != "pending" || !observation.OriginalUnknown {
						t.Fatal("bound observed-order status absent", observation, err)
					}
					f.mu.Lock()
					postsAfter, certAfter := f.posts, f.certGets
					f.mu.Unlock()
					if postsAfter != postsBefore+1 || certAfter != certBefore {
						t.Fatal("status query did not make exactly one signed read-only POST")
					}
					now := snapshot()
					if now[1] != after[1] || now[2] != after[2] || now[3] != after[3] {
						t.Fatal("status inspection changed the order or challenged/finalized")
					}
					preserved, _ := j.Load(ctx)
					again, _ := json.Marshal(preserved)
					if !bytes.Equal(pin, again) {
						t.Fatal("status inspection wrote to the issuance journal")
					}
					options.Approval.ID = "cannot-renew-read-by-changing-id"
					options.Authority = approvedResumedRead{options.Approval}
					if _, err := OpenResumedOrderReader(ctx, options); err == nil || snapshot() != now {
						t.Fatal("a renamed approval created a second status request")
					}
				}
				return
			}
			if label == "held-finalize" || strings.HasPrefix(label, "recover-") {
				if !errors.Is(err, ErrUnknown) || accepted || after[1] != before[1]+1 || after[3] != before[3]+1 || e != nil || len(rows) != 4 || rows[2].Phase != "finalize-intent" || rows[3].Phase != "unknown" {
					t.Fatalf("processing boundary missing: %v %v %v", err, before, after)
				}
				resumed.Close()
				o.Broker = NewBroker()
				if _, err := NewResumedRenewal(ctx, o, oldStore, old.Chain, a); err == nil || snapshot() != after {
					t.Fatal("processing order was reopened for another signed issuance")
				}
				pin, _ := json.Marshal(rows)
				approval := ResumedOrderReadApproval{ID: "read-held", Renewal: a, JournalSHA256: recoveryHash(pin)}
				r, err := OpenResumedOrderReader(ctx, ResumedOrderReadOptions{Predecessor: oldStore, Journal: j, Audit: &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}, AccountKey: o.AccountKey, Authority: approvedResumedRead{approval}, Approval: approval, Timeout: 3 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				obs, err := r.Inspect(ctx)
				last := snapshot()
				if err != nil || obs.Status != "processing" || !obs.OriginalUnknown || obs.RetryAfterSeconds != 121 || last[1] != after[1] || last[3] != after[3] {
					t.Fatalf("processing observation changed issuer state: %v %v %v", obs, err, last)
				}
				if label != "held-finalize" {
					verifyIssuedHandshake(t, old.Chain, issued.LeafKey, f.issuerRoots)
					f.mu.Lock()
					f.finalizeHeld = false
					block, _ := pem.Decode(f.chain)
					reads := f.certGets
					f.mu.Unlock()
					if block == nil {
						t.Fatal("held CA did not retain its issued bytes")
					}
					certificateURL := f.url("cert/2")
					if label == "recover-wrong-url" {
						certificateURL = f.url("cert/other-order")
					}
					if label == "recover-role-overlap" {
						aliased, _ := json.Marshal(map[string]string{"newNonce": f.url("nonce"), "newAccount": f.url("new-account"), "newOrder": f.url("new-order"), "keyChange": certificateURL})
						f.mu.Lock()
						f.directoryRaw = string(aliased)
						f.mu.Unlock()
					}
					grant := ResumedCertificateReadApproval{ID: "read-cert", Renewal: a, JournalSHA256: recoveryHash(pin), CertificateURL: certificateURL}
					certOptions := ResumedCertificateReadOptions{
						Predecessor: oldStore, Journal: j, Audit: &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()},
						AccountKey: o.AccountKey, PreviousLeaf: old.Chain[0], Approval: grant, Authority: approvedResumedCertificateRead{grant}, Timeout: 3 * time.Second}
					candidate, err := FetchResumedOrderCertificate(ctx, certOptions)
					f.mu.Lock()
					fetched := f.certGets - reads
					f.mu.Unlock()
					remaining, _ := j.Load(ctx)
					again, _ := json.Marshal(remaining)
					final := snapshot()
					if !bytes.Equal(again, pin) || final[1] != after[1] || final[2] != after[2] || final[3] != after[3] {
						t.Fatal("certificate retrieval changed original journal or repeated issuance")
					}
					if label == "recover-valid" {
						if err != nil || fetched != 1 || len(candidate.Chain) != 2 || !bytes.Equal(candidate.Chain[0], block.Bytes) || candidate.Fingerprint != recoveryHash(block.Bytes) {
							t.Fatalf("bound certificate bytes not returned: %v (%d fetches)", err, fetched)
						}
						verifyIssuedHandshake(t, candidate.Chain, next.LeafKey, f.issuerRoots)
						certOptions.Approval.ID = "rename-does-not-reopen"
						certOptions.Authority = approvedResumedCertificateRead{certOptions.Approval}
						if _, e := FetchResumedOrderCertificate(ctx, certOptions); e == nil || snapshot() != final {
							t.Fatal("renamed grant reopened the same fetch")
						}
					} else {
						want := 1
						if label == "recover-wrong-url" || label == "recover-role-overlap" {
							want = 0
						}
						if label == "recover-wrong-key" {
							leaf, e := x509.ParseCertificate(block.Bytes)
							if e != nil {
								t.Fatal(e)
							}
							if _, e := leaf.Verify(x509.VerifyOptions{Roots: f.issuerRoots, DNSName: "owned.test"}); e != nil {
								t.Fatal(e)
							}
						}
						if err == nil || fetched != want || len(candidate.Chain) != 0 || candidate.Fingerprint != "" {
							t.Fatalf("substituted certificate accepted or contacted: %v (%d fetches)", err, fetched)
						}
						verifyIssuedHandshake(t, old.Chain, issued.LeafKey, f.issuerRoots)
					}
				}
				return
			}
			if label == "journal-refuses-finalize" {
				if !errors.Is(err, ErrUnknown) || accepted || after[1] != before[1]+1 || after[2] != before[2]+1 || after[3] != before[3] || e != nil || len(rows) != 3 || rows[2].Phase != "unknown" {
					t.Fatalf("failed finalize checkpoint did not fence network: %v %v %v", err, before, after)
				}
				return
			}
			if label == "unknown-order" {
				if !errors.Is(err, ErrUnknown) || accepted || after[1] != before[1]+1 || e != nil || len(rows) != 2 || rows[1].Phase != "unknown" {
					t.Fatalf("uncertain order permit not fenced: %v %v", err, rows)
				}
			} else {
				wantChallenges := before[2]
				if label != "approved-reuse" {
					wantChallenges++
				}
				if err != nil || !accepted || out.Fingerprint == old.Fingerprint || e != nil || len(rows) != 4 || rows[1].Phase != "order-observed" || rows[2].Phase != "finalize-intent" || rows[3].Phase != "issued" ||
					rows[1].OrderURL != f.url("order/2") || rows[2].OrderURL != rows[1].OrderURL || rows[3].OrderURL != rows[1].OrderURL ||
					after[1] != before[1]+1 || after[2] != wantChallenges || after[3] != before[3]+1 {
					t.Fatalf("restart didn't run one exact renewal: %v (%v=>%v) %v", err, before, after, rows)
				}
			}
			if label == "due" || label == "approved-reuse" {
				record := rows[1]
				authURL := f.url("authz/2")
				if label == "approved-reuse" {
					authURL = f.url("authz/1")
				}
				want := ResumedOrderBinding{AccountURL: f.url("account/1"), FinalizeURL: f.url("finalize/2"), AuthorizationURL: authURL}
				got, valid := DecodeResumedOrderBinding(record.OrderBinding)
				if !valid || got != want || rows[0].OrderBinding != "" || rows[2].OrderBinding != "" || rows[3].OrderBinding != "" {
					t.Fatal("observed checkpoint did not pin the exact original issuer roles")
				}
			}
			gate.mu.Lock()
			for _, effect := range gate.seen {
				if effect.Role == "account-create" {
					t.Error("restarted renewal registered another account")
				}
			}
			gate.mu.Unlock()
			resumed.Close()
			o.Broker = NewBroker()
			if _, err = NewResumedRenewal(ctx, o, oldStore, old.Chain, a); err == nil {
				t.Fatal("a second restarted controller could reuse the spent journal")
			}
			// Recovery has only the durable records and the public trust roots.
			expected := registered.Intent
			expected.ID, expected.Purpose, expected.Binding = next.ID, "renew", next.Binding
			expected.LeafSPKI, expected.PreviousFingerprint = a.NextLeafSPKI, old.Fingerprint
			proof, err := RestoreVerifiedRenewal(ctx, j, o.Authority, expected, o.IssuerRoots)
			recovered, ok := proof.ReplacementFor(old.Fingerprint)
			if label == "due" || label == "approved-reuse" {
				if err != nil || !ok || recovered.Fingerprint != out.Fingerprint || !bytes.Equal(recovered.Chain[0], out.Chain[0]) {
					t.Fatalf("durably issued observed-order chain did not restore: %v", err)
				}
				mutated := append([]Record(nil), rows...)
				mutated[1].OrderURL = f.url("order/999")
				_, err = RestoreVerifiedRenewal(ctx, &memoryJournal{records: mutated}, o.Authority, expected, o.IssuerRoots)
				if !errors.Is(err, ErrUnknown) {
					t.Fatalf("restored a chain from a different observed order: %v", err)
				}
				_, err = RestoreVerifiedRenewal(ctx, &memoryJournal{records: rows[:3]}, o.Authority, expected, o.IssuerRoots)
				if !errors.Is(err, ErrUnknown) {
					t.Fatalf("restored an observed but unissued order: %v", err)
				}
			} else if !errors.Is(err, ErrUnknown) || ok {
				t.Fatalf("an ambiguous attempt became recoverable: %v", err)
			}
			remaining, _ := oldStore.Load(ctx, issued.ID)
			if snapshot() != after || !bytes.Equal(remaining, frozen) {
				t.Fatal("prior state mutated or a second issuance occurred")
			}
		})
	}
}

type approvedResumedRead struct{ exact ResumedOrderReadApproval }

func (a approvedResumedRead) CheckResumedOrderRead(_ context.Context, got ResumedOrderReadApproval) error {
	if got != a.exact {
		return ErrDenied
	}
	return nil
}

type approvedResumedCertificateRead struct {
	exact ResumedCertificateReadApproval
}

func (a approvedResumedCertificateRead) CheckResumedCertificateRead(_ context.Context, got ResumedCertificateReadApproval) error {
	if got != a.exact {
		return ErrDenied
	}
	return nil
}

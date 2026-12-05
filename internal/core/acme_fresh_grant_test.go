package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func freshGrantFixture(t *testing.T) (issueLedgerFixture, *ACMEIssueLedger, freshRecordedInput, freshOwnerScope, *freshOwnedSource) {
	t.Helper()
	f := nativeIssueFixture(t)
	l, e := OpenACMEIssueLedger(context.Background(), f.s)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.ClaimFresh(context.Background(), f.o); e != nil {
		t.Fatal(e)
	}
	f.v.mu.Lock()
	p, e := f.v.decrypt()
	if e != nil {
		f.v.mu.Unlock()
		t.Fatal(e)
	}
	var a, leaf ACMEVaultRef
	for _, item := range p.Items {
		if item.Ref.ID == f.o.AccountRef {
			a = item.Ref
		}
		if item.Ref.ID == f.o.LeafRef {
			leaf = item.Ref
		}
	}
	clearACMEPayload(&p)
	f.v.mu.Unlock()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = listener.Close() })
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	spec := Spec{Name: "owned-source", Kind: "http", Listen: listener.Addr().String(), Target: "127.0.0.1:18444", HTTPHost: "owned.test:" + port, Enabled: true}
	scope := freshOwnerScope{Owner: f.b.Owner, Session: f.o.Intent.Binding.Session, IdentityEpoch: strings.Repeat("a", 64), IdentityVersion: 1, ConfigVersion: f.o.Intent.Binding.Revision - 1, Expires: time.Now().Add(time.Minute)}
	source, e := newFreshOwnedSource(listener, spec, NewID(), scope.Expires)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { source.retire(); source.join() })
	input := freshRecordedInput{Version: 2, NonceURL: f.o.NonceURL, Native: acmeInstallationInput{Version: 1, ID: f.o.Owner.Installation, IssuerID: "owned-issuer", AccountID: "owned-account", SourceService: spec.Name, IdentityEpoch: scope.IdentityEpoch, Binding: f.b, Account: a, Leaves: []ACMEVaultRef{leaf}, DirectoryURL: f.o.Intent.DirectoryURL, Address: f.o.Intent.Address, TermsURL: f.o.Intent.TermsURL, TransportCertificates: f.o.TransportCertificates, IssuerCertificates: f.o.IssuerCertificates}}
	return f, l, input, scope, source
}
func TestFreshGrantSealsActualClaimAndRejectsBindings(t *testing.T) {
	f, l, input, scope, source := freshGrantFixture(t)
	for _, mode := range []string{"version", "nonce", "owner", "session", "book", "config", "account", "leaf", "trust", "source", "expired"} {
		t.Run(mode, func(t *testing.T) {
			in, sc := input, scope
			in.Native.Leaves = append([]ACMEVaultRef(nil), input.Native.Leaves...)
			switch mode {
			case "version":
				in.Version = 1
			case "nonce":
				in.NonceURL += "other"
			case "owner":
				sc.Owner = strings.Repeat("b", 64)
			case "session":
				sc.Session += "other"
			case "book":
				sc.IdentityEpoch = strings.Repeat("b", 64)
			case "config":
				sc.ConfigVersion++
			case "account":
				in.Native.Account.Revision++
			case "leaf":
				in.Native.Leaves[0].SPKI = strings.Repeat("0", 64)
			case "trust":
				in.Native.IssuerCertificates = nil
			case "source":
				in.Native.SourceService = "other"
			case "expired":
				sc.Expires = time.Now().Add(-time.Second)
			}
			if g, e := newFreshIssueGrant(context.Background(), l, in, sc, source); e == nil || g != nil {
				t.Fatal("inexact grant accepted")
			}
		})
	}
	g, e := newFreshIssueGrant(context.Background(), l, input, scope, source)
	if e != nil {
		t.Fatal(e)
	}
	input.Native.TransportCertificates[0][0] ^= 1
	input.Native.Leaves[0].ID = "mutated"
	if g.data.origin.TransportCertificates[0][0] != 0x30 || g.data.leaf.ID != f.o.LeafRef {
		t.Fatal("mutable caller grant")
	}
}
func TestFreshPrivatePurposeSignsOnlyWhileAdmitted(t *testing.T) {
	f, l, input, scope, source := freshGrantFixture(t)
	g, e := newFreshIssueGrant(context.Background(), l, input, scope, source)
	if e != nil {
		t.Fatal(e)
	}
	r, e := newFreshIssueRunner(g)
	if e != nil {
		t.Fatal(e)
	}
	ctx, release, e := r.begin(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	defer r.retire()
	digest := sha256.Sum256([]byte("owned internal adapter mechanism, not a JWS permission proof"))
	for _, role := range []string{"account", "leaf"} {
		s := freshPurposeSigner{runner: r, role: role}
		sig, e := s.Sign(rand.Reader, digest[:], crypto.SHA256)
		if e != nil {
			t.Fatal(e)
		}
		pub, ok := s.Public().(*ecdsa.PublicKey)
		if !ok || !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatal("real local signature invalid")
		}
	}
	bad := freshPurposeSigner{runner: r, role: "other"}
	if _, e = bad.Sign(rand.Reader, digest[:], crypto.SHA256); e == nil {
		t.Fatal("arbitrary purpose")
	}
	if _, e = f.v.Lease(f.b, input.Native.Account); e == nil {
		t.Fatal("generic Lease opened")
	}
	r.retire()
	if ctx.Err() == nil {
		t.Fatal("admission ctx not cancelled")
	}
	s := freshPurposeSigner{runner: r, role: "account"}
	if _, e = s.Sign(rand.Reader, digest[:], crypto.SHA256); e == nil {
		t.Fatal("sign after retire")
	}
	if _, _, e = r.begin(context.Background()); e == nil {
		t.Fatal("runner replay")
	}
}
func TestFreshPrivateSignLateCustodyAndCancel(t *testing.T) {
	for _, mode := range []string{"custody", "cancel", "close"} {
		t.Run(mode, func(t *testing.T) {
			f, l, input, scope, source := freshGrantFixture(t)
			g, e := newFreshIssueGrant(context.Background(), l, input, scope, source)
			if e != nil {
				t.Fatal(e)
			}
			r, e := newFreshIssueRunner(g)
			if e != nil {
				t.Fatal(e)
			}
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, release, e := r.begin(parent)
			if e != nil {
				t.Fatal(e)
			}
			defer release()
			defer r.retire()
			f.v.fault = func(at string) error {
				if at != "fresh.sign.after" {
					return nil
				}
				switch mode {
				case "custody":
					return f.v.writeJournal("revoked", f.v.raw, f.v.raw)
				case "cancel":
					cancel()
				case "close":
					f.v.life.Lock()
					f.v.closed = true
					f.v.life.Unlock()
				}
				return nil
			}
			d := sha256.Sum256([]byte("owned"))
			s := freshPurposeSigner{runner: r, role: "account"}
			sig, e := s.Sign(rand.Reader, d[:], crypto.SHA256)
			if e == nil || len(sig) > 0 {
				t.Fatal("late signature published")
			}
		})
	}
}

func TestFreshGrantSameClaimConcurrentMintIsSingleUse(t *testing.T) {
	_, l, input, scope, source := freshGrantFixture(t)
	copied := *l
	const count = 8
	results := make(chan bool, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			handle := l
			if i%2 == 1 {
				handle = &copied
			}
			g, err := newFreshIssueGrant(context.Background(), handle, input, scope, source)
			results <- err == nil && g != nil
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("same actual owned claim minted %d grants; want exactly one", successes)
	}
}

package acmeissuer

import (
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestDueRenewalUsesAuthenticatedPredecessorAndRealFreshChallenge(t *testing.T) {
	for _, tt := range []struct {
		name     string
		lifetime time.Duration
		due      bool
	}{{"upcoming", time.Hour, false}, {"due", 85 * time.Second, true}} {
		t.Run(tt.name, func(t *testing.T) {
			broker := NewBroker()
			f := fixture(t, broker)
			f.firstLifetime = tt.lifetime
			a, j := &allowAuthority{}, &memoryJournal{}
			c, err := New(options(t, f, broker, a, j))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx := t.Context()
			binding := Binding{Owner: "owned-management", Session: "owned-session", Revision: 1}
			names := []string{"owned.test"}
			keyA := key(t)
			prev, err := c.Issue(ctx, Request{ID: "native-first", Binding: binding, Names: names, LeafKey: keyA})
			if err != nil {
				t.Fatal(err)
			}
			var serving atomic.Pointer[tls.Certificate]
			serving.Store(&tls.Certificate{Certificate: prev.Chain, PrivateKey: keyA})
			listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
			listener.TLS = &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return serving.Load(), nil }}
			listener.StartTLS()
			defer listener.Close()
			observed := func() string {
				conn, err := tls.Dial("tcp", listener.Listener.Addr().String(), &tls.Config{RootCAs: f.issuerRoots, ServerName: names[0], MinVersion: tls.VersionTLS12})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				state := conn.ConnectionState()
				if state.DidResume || len(state.PeerCertificates) == 0 {
					t.Fatal("not a fresh full TLS handshake")
				}
				h := sha256.Sum256(state.PeerCertificates[0].Raw)
				return hex.EncodeToString(h[:])
			}
			if got := observed(); got != prev.Fingerprint {
				t.Fatalf("initial leaf: %s", got)
			}
			var deployNative func(Result, crypto.Signer)
			binary := os.Getenv("HAPPY_ACME_RENEW_WITNESS_BINARY")
			publicOnly := tt.due && binary != "" && os.Getenv("HAPPY_ACME_RENEW_WITNESS_PUBLIC") == "1"
			if tt.due && binary != "" && !publicOnly {
				deployNative = newNativeRenewalWitness(t, binary, prev, keyA, "")
			}
			keyB := key(t)
			if publicOnly {
				keyB = keyA
			}
			r := Request{ID: "native-renew", Binding: binding, Names: names, LeafKey: keyB, PreviousFingerprint: prev.Fingerprint}
			wrong := r
			wrong.Binding.Revision++
			if _, err := c.RenewWhenDue(ctx, wrong); !errors.Is(err, ErrDenied) {
				t.Fatalf("unbound renewal not denied: %v", err)
			}
			snapshot := func() (posts, orders, checks, finalized int) {
				f.mu.Lock()
				defer f.mu.Unlock()
				return f.posts, f.orders, f.checks, f.finalizePosts
			}
			before, _, _, _ := snapshot()
			a.inspect = func(i Intent) bool {
				return i.Purpose == "renew" && i.PreviousFingerprint == prev.Fingerprint && i.Binding == binding && i.ID == r.ID
			}
			next, err := c.RenewWhenDue(ctx, r)
			posts, orders, checks, finalized := snapshot()
			if !tt.due {
				if !errors.Is(err, ErrRenewalNotDue) || next.Fingerprint != "" || posts != before || len(j.records) != 2 {
					t.Fatalf("early tick had a side effect: %v", err)
				}
				if got := observed(); got != prev.Fingerprint {
					t.Fatal("early tick changed the leaf")
				}
				return
			}
			if err != nil || next.Fingerprint == "" || next.Fingerprint == prev.Fingerprint || orders != 2 || checks != 2 || finalized != 2 ||
				len(j.records) != 4 || j.records[2].Phase != "intent" || j.records[3].Phase != "issued" ||
				j.records[3].Fingerprint != next.Fingerprint {
				t.Fatalf("expected exactly one due renewal with real HTTP-01: %v orders=%d HTTP-01=%d", err, orders, checks)
			}
			if publicOnly {
				deployNative = newNativeRenewalWitness(t, binary, prev, keyA, next.Fingerprint)
			}
			if deployNative != nil {
				deployNative(next, keyB)
			}
			serving.Store(&tls.Certificate{Certificate: next.Chain, PrivateKey: keyB})
			if got := observed(); got != next.Fingerprint {
				t.Fatalf("rotated loopback TLS returned wrong leaf: %s", got)
			}
			if _, err = c.RenewWhenDue(ctx, r); !errors.Is(err, ErrDenied) {
				t.Fatalf("a repeat attempted an order: %v", err)
			}
			if later, _, _, _ := snapshot(); later != posts {
				t.Fatal("a repeat sent more protocol requests")
			}
			t.Logf("HTTPS ACME on %s used HTTP-01 listener %s, renewals=1, distinct fresh management handshake on %s", f.server.Listener.Addr(), f.challenge.Listener.Addr(), listener.Listener.Addr())
		})
	}
}

func TestDueRenewalFixedEffectsReuseOnlyAuthenticatedAccount(t *testing.T) {
	broker := NewBroker()
	f := fixture(t, broker)
	f.firstLifetime = 85 * time.Second
	a, j, gate := &allowAuthority{}, &memoryJournal{}, &ownedEffectGate{}
	o := options(t, f, broker, a, j)
	o.EffectGate = gate
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := Request{ID: "owned-gate-first", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	old, err := c.Issue(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	r.ID, r.LeafKey, r.PreviousFingerprint = "owned-gate-renew", key(t), old.Fingerprint
	a.inspect = func(i Intent) bool {
		return i.ID == r.ID && i.Binding == r.Binding && i.Purpose == "renew" && i.PreviousFingerprint == old.Fingerprint
	}
	got, err := c.RenewVerifiedWhenDue(t.Context(), r)
	result, authorized := got.ReplacementFor(old.Fingerprint)
	if err != nil || !authorized || len(result.Chain) != 2 || result.Fingerprint == old.Fingerprint {
		t.Fatalf("fixed effects blocked the existing authorized account: result=%t error=%v", authorized, err)
	}
	f.mu.Lock()
	orders, challenges := f.orders, f.checks
	f.mu.Unlock()
	if orders != 2 || challenges != 2 || len(j.records) != 4 ||
		j.records[3].Phase != "issued" || j.records[3].Fingerprint != result.Fingerprint {
		t.Fatalf("wrong accepted renewal effects: orders=%d challenges=%d records=%d", orders, challenges, len(j.records))
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	accounts, renewOrders := 0, 0
	for _, effect := range gate.seen {
		if effect.Role == "account-create" {
			accounts++
		}
		if effect.Role == "order-create" && effect.Intent.ID == r.ID && effect.Intent.Purpose == "renew" {
			renewOrders++
		}
	}
	if accounts != 1 || renewOrders != 1 || len(gate.active) != 0 {
		t.Fatalf("unexpected leased effects: account creates=%d renew orders=%d remaining=%d", accounts, renewOrders, len(gate.active))
	}
}

func TestDueRenewalRejectsMissingOrDifferentOriginAccountBeforeAdmission(t *testing.T) {
	for _, kid := range []string{"", "https://elsewhere.test:443/acme/account/1"} {
		t.Run(kid, func(t *testing.T) {
			broker := NewBroker()
			f := fixture(t, broker)
			f.firstLifetime = 85 * time.Second
			j, gate := &memoryJournal{}, &ownedEffectGate{}
			o := options(t, f, broker, &allowAuthority{}, j)
			o.EffectGate = gate
			c, err := New(o)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			r := Request{ID: "before-closed-account", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
			old, err := c.Issue(t.Context(), r)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := func() [5]int {
				f.mu.Lock()
				defer f.mu.Unlock()
				gate.mu.Lock()
				defer gate.mu.Unlock()
				return [5]int{f.posts, f.orders, f.checks, len(j.records), len(gate.seen)}
			}
			r.ID, r.PreviousFingerprint = "after-closed-account", old.Fingerprint
			c.client.KID = acme.KeyID(kid)
			before := snapshot()
			after, err := c.RenewWhenDue(t.Context(), r)
			if !errors.Is(err, ErrDenied) || after.Fingerprint != "" || snapshot() != before {
				t.Fatalf("invalid predecessor account received journal or CA admission: %v", err)
			}
		})
	}
}

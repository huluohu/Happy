package acmeissuer

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type reviewTransitionGate struct {
	ownedEffectGate
	kind       EffectKind
	role       string
	transition func()
}

func (g *reviewTransitionGate) Acquire(ctx context.Context, e Effect) (EffectLease, error) {
	l, err := g.ownedEffectGate.Acquire(ctx, e)
	if err == nil && e.Kind == g.kind && e.Role == g.role {
		g.transition()
	}
	return l, err
}
func TestIndependentEffectDispatchRechecksAuthorityAfterAcquisition(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	a := &allowAuthority{}
	gate := &reviewTransitionGate{kind: EffectDispatch, role: "account-create", transition: func() { a.mu.Lock(); a.deny = true; a.mu.Unlock() }}
	o := options(t, f, b, a, &memoryJournal{})
	o.EffectGate = gate
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	out, e := c.Issue(context.Background(), independentRequest(t, "review-admission"))
	if e == nil || len(out.Chain) != 0 {
		t.Fatal("revoked issuance succeeded")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != 0 {
		t.Fatalf("official client dispatched %d POST after authority revoked during effect acquisition", f.posts)
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if len(gate.active) != 0 {
		t.Fatal("lease leaked")
	}
}
func TestIndependentEffectChallengeRechecksAuthorityAfterAcquisition(t *testing.T) {
	var revoked atomic.Bool
	gate := &reviewTransitionGate{kind: EffectChallenge, role: "http-01", transition: func() { revoked.Store(true) }}
	b := NewBroker()
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	check := func() error {
		if revoked.Load() {
			return ErrDenied
		}
		return nil
	}
	if e := b.installAdmitted("owned.test", token, "owned-challenge-response", time.Now().Add(time.Minute), check, gate, Intent{ID: "review-challenge", Names: []string{"owned.test"}}); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(b)
	defer server.Close()
	req, _ := http.NewRequest("GET", server.URL+"/.well-known/acme-challenge/"+token, nil)
	req.Host = "owned.test"
	res, e := server.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if !revoked.Load() {
		t.Fatal("boundary not reached")
	}
	if res.StatusCode == 200 || string(body) == "owned-challenge-response" {
		t.Fatal("challenge published after authority revoked during effect acquisition")
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if len(gate.active) != 0 {
		t.Fatal("lease leaked")
	}
}

func TestIndependentEffectChallengeCancellationDuringFinalAuthorityCheck(t *testing.T) {
	gate := &ownedEffectGate{}
	b := NewBroker()
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	var calls atomic.Int32
	check := func() error {
		if calls.Add(1) == 2 {
			gate.retire()
		}
		return nil
	}
	if e := b.installAdmitted("owned.test", token, "owned-challenge-response", time.Now().Add(time.Minute), check, gate, Intent{ID: "review-cancel", Names: []string{"owned.test"}}); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(b)
	defer server.Close()
	req, _ := http.NewRequest("GET", server.URL+"/.well-known/acme-challenge/"+token, nil)
	req.Host = "owned.test"
	res, e := server.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if calls.Load() != 2 {
		t.Fatal("final authority boundary not reached")
	}
	if res.StatusCode == 200 || string(body) == "owned-challenge-response" {
		t.Fatal("challenge published from cancelled effect lease")
	}
	gate.wg.Wait()
}

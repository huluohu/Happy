package acmeissuer

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type ownedEffectGate struct {
	mu      sync.Mutex
	stopped bool
	active  map[*ownedEffectLease]bool
	seen    []Effect
	wg      sync.WaitGroup
}
type ownedEffectLease struct {
	g      *ownedEffectGate
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

func (g *ownedEffectGate) Acquire(ctx context.Context, effect Effect) (EffectLease, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped || ctx.Err() != nil {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithCancel(ctx)
	l := &ownedEffectLease{g: g, ctx: ctx, cancel: cancel}
	if g.active == nil {
		g.active = map[*ownedEffectLease]bool{}
	}
	g.active[l] = true
	g.seen = append(g.seen, effect)
	g.wg.Add(1)
	return l, nil
}
func (l *ownedEffectLease) Context() context.Context { return l.ctx }
func (l *ownedEffectLease) Release() {
	l.once.Do(func() { l.g.mu.Lock(); delete(l.g.active, l); l.g.mu.Unlock(); l.cancel(); l.g.wg.Done() })
}
func (g *ownedEffectGate) retire() {
	g.mu.Lock()
	g.stopped = true
	for l := range g.active {
		l.cancel()
	}
	g.mu.Unlock()
}
func TestFixedEffectActualProtocolAndCSR(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	gate := &ownedEffectGate{}
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	o.EffectGate = gate
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	req := Request{ID: "fixed-protocol", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	out, e := c.Issue(context.Background(), req)
	if e != nil || len(out.Chain) != 2 {
		t.Fatal("actual official-client protocol", e)
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	kinds := map[EffectKind]int{}
	for _, x := range gate.seen {
		if x.Intent.ID != req.ID || x.Intent.Binding != req.Binding || len(x.Intent.Names) != 1 || x.Intent.Names[0] != "owned.test" {
			t.Fatal("unbound effect")
		}
		kinds[x.Kind]++
	}
	if kinds[EffectDispatch] < 8 || kinds[EffectCSR] != 1 || kinds[EffectChallenge] != 1 || len(gate.active) != 0 {
		t.Fatal("missing effect leases", kinds, len(gate.active))
	}
}
func TestFixedEffectDispatchLeaseCoversRealResponseBody(t *testing.T) {
	entered := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"newNonce":`))
		w.(http.Flusher).Flush()
		close(entered)
		<-r.Context().Done()
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	gate := &ownedEffectGate{}
	c, e := New(Options{DirectoryURL: server.URL + "/directory", Address: strings.TrimPrefix(server.URL, "https://"), TransportRoots: roots, IssuerRoots: roots, AccountKey: key(t), Authority: &allowAuthority{}, Journal: &memoryJournal{}, Broker: NewBroker(), Timeout: 5 * time.Second, MaxRequests: 32, EffectGate: gate})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		_, e := c.Issue(context.Background(), Request{ID: "body-held", Binding: Binding{"owner", "session", 1}, Names: []string{"owned.test"}, LeafKey: key(t)})
		done <- e
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("actual headers not received")
	}
	gate.mu.Lock()
	n := len(gate.active)
	gate.mu.Unlock()
	if n != 1 {
		t.Fatalf("lease released at headers instead of body completion: %d", n)
	}
	gate.retire()
	gate.wg.Wait()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancelled response accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request not cancelled/joined")
	}
}

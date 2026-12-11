//go:build linux

package frpingress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"testing"
)

type namedTestWorkers struct {
	current   NamedObservation
	stops     []Slot
	onStop    func(Slot)
	onObserve func()
}

func (w *namedTestWorkers) ObserveNamed(context.Context) (NamedObservation, error) {
	if w.onObserve != nil {
		w.onObserve()
	}
	return w.current, nil
}
func (w *namedTestWorkers) StopExactNamed(ctx context.Context, slot Slot, run [32]byte) error {
	if ctx.Err() != nil || w.current.Runs[slot] != run {
		return ErrRetirementStale
	}
	if w.onStop != nil {
		w.onStop(slot)
	}
	w.stops = append(w.stops, slot)
	w.current.Runs[slot] = [32]byte{}
	return nil
}
func retirementFixture(t *testing.T) (*os.Root, PairBinding, *namedTestWorkers) {
	t.Helper()
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = root.Close() })
	p := PairBinding{Generation: [32]byte{1}, Services: [2]ServiceBinding{
		{ID: [32]byte{2}, Route: Route{Host: "a.frp.test", Backend: netip.MustParseAddrPort("127.0.0.1:17451")}},
		{ID: [32]byte{3}, Route: Route{Host: "b.frp.test", Backend: netip.MustParseAddrPort("127.0.0.1:17452")}}}}
	binding, e := p.Fingerprint()
	if e != nil {
		t.Fatal(e)
	}
	w := &namedTestWorkers{current: NamedObservation{Binding: binding, Runs: [2][32]byte{{4}, {5}}}}
	return root, p, w
}
func TestNamedRetirementDurableExactAndBootReread(t *testing.T) {
	root, p, w := retirementFixture(t)
	ctx := t.Context()
	if c, e := Open(ctx, root, p, w); c != nil || e == nil {
		t.Fatal("missing journal opened")
	}
	if e := Initialize(root, p); e != nil {
		t.Fatal(e)
	}
	c, e := Open(ctx, root, p, w)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if other, e := Open(ctx, root, p, w); other != nil || e == nil {
		t.Fatal("second controller admitted")
	}
	orig, e := root.ReadFile(retirementFile)
	if e != nil {
		t.Fatal(e)
	}
	binding, v, _ := c.Snapshot()
	desired := RetirementReview{Slot: Primary, Binding: binding, Version: v, Run: [32]byte{4}, SiblingRun: [32]byte{5}}
	stale := desired
	stale.Version++
	if got, e := c.Retire(ctx, stale); got.Durable || !errors.Is(e, ErrRetirementStale) {
		t.Fatalf("stale request: %+v %v", got, e)
	}
	stale = desired
	stale.SiblingRun = [32]byte{9}
	if got, e := c.Retire(ctx, stale); got.Durable || !errors.Is(e, ErrRetirementStale) {
		t.Fatalf("wrong active sibling: %+v %v", got, e)
	}
	after, e := root.ReadFile(retirementFile)
	if e != nil || !bytes.Equal(orig, after) || len(w.stops) != 0 {
		t.Fatal("stale changed state")
	}
	w.onStop = func(slot Slot) {
		durable, e := readRecord(root, binding)
		if e != nil || durable.Version != 2 || durable.Withdrawn != ([2]bool{true, false}) || slot != Primary || !c.gate.states[Primary].withdrawn || c.gate.states[Secondary].withdrawn {
			t.Fatal("stop not preceded by durable scoped fence")
		}
	}
	got, e := c.Retire(ctx, desired)
	if e != nil || !got.Durable || !got.Drained || !got.WorkerStopped || !got.SameSiblingObserved || got.Version != 2 || len(w.stops) != 1 || w.stops[0] != Primary {
		t.Fatalf("retire %+v %v stops %v", got, e, w.stops)
	}
	if e := c.Close(); e != nil {
		t.Fatal(e)
	}
	c2, e := Open(ctx, root, p, w)
	if e != nil {
		t.Fatal(e)
	}
	defer c2.Close()
	if !c2.gate.states[Primary].withdrawn || c2.gate.states[Secondary].withdrawn || len(w.stops) != 1 {
		t.Fatal("restart lifted A or disturbed B")
	}
	if e := c2.Close(); e != nil {
		t.Fatal(e)
	}
	foreign := p
	foreign.Services[0].Route.Host = "replacement.frp.test"
	if c, e := Open(ctx, root, foreign, w); c != nil || e == nil {
		t.Fatal("new binding inherited journal")
	}
	if e := root.Remove(retirementFile); e != nil {
		t.Fatal(e)
	}
	if c, e := Open(ctx, root, p, w); c != nil || e == nil {
		t.Fatal("missing journal resurrected A")
	}
	if e := Initialize(root, p); e == nil {
		t.Fatal("existing named custody allowed blind reinitialize")
	}
}
func TestNamedRetirementWriteUncertaintyStaysScoped(t *testing.T) {
	for _, attempted := range []bool{false, true} {
		name := "before-publication"
		if attempted {
			name = "after-publication-uncertain"
		}
		t.Run(name, func(t *testing.T) {
			root, p, w := retirementFixture(t)
			ctx := t.Context()
			if e := Initialize(root, p); e != nil {
				t.Fatal(e)
			}
			c, e := Open(ctx, root, p, w)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.persist = func(record) (bool, error) { return attempted, io.ErrUnexpectedEOF }
			binding, v, _ := c.Snapshot()
			got, e := c.Retire(ctx, RetirementReview{Slot: Primary, Binding: binding, Version: v, Run: [32]byte{4}, SiblingRun: [32]byte{5}})
			if got.Durable || got.Version != 0 || !errors.Is(e, ErrRetirementUnavailable) && !errors.Is(e, ErrRetirementUnconfirmed) ||
				len(w.stops) != map[bool]int{true: 1}[attempted] || c.gate.states[Primary].withdrawn != attempted || c.gate.states[Secondary].withdrawn {
				t.Fatalf("misclassified durability/authority: %+v %v, stops %v", got, e, w.stops)
			}
		})
	}
}

func TestNamedRetirementListenerLossBeforeDurableCommit(t *testing.T) {
	root, p, w := retirementFixture(t)
	ctx := t.Context()
	if e := Initialize(root, p); e != nil {
		t.Fatal(e)
	}
	c, e := Open(ctx, root, p, w)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	original, e := root.ReadFile(retirementFile)
	if e != nil {
		t.Fatal(e)
	}
	listener, stop := context.WithCancel(ctx)
	defer stop()
	binding, version, _ := c.Snapshot()
	exact := RetirementReview{Slot: Primary, Binding: binding, Version: version, Run: w.current.Runs[Primary], SiblingRun: w.current.Runs[Secondary]}
	w.onObserve = stop
	if got, e := c.RetireWhileListening(ctx, exact, listener); got.Durable || !errors.Is(e, ErrRetirementStale) {
		t.Fatalf("listener lost at final check was not fenced: %+v %v", got, e)
	}
	after, e := root.ReadFile(retirementFile)
	_, v, retired := c.Snapshot()
	if e != nil || !bytes.Equal(after, original) || v != version || retired != ([2]bool{}) ||
		len(w.stops) != 0 || w.current.Runs[Primary] != exact.Run || w.current.Runs[Secondary] != exact.SiblingRun {
		t.Fatal("listener loss changed retirement or either exact worker")
	}
}

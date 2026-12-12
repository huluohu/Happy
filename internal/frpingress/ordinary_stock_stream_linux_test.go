//go:build linux

package frpingress

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

// Matches the exact four-method shape retained in the pinned
// visitor.STCPStream. The named callback type must still be projected in the
// pinned helper package by an independent release review.
type stockMethodShape interface {
	Current() bool
	StartWork(net.Conn, func() error) error
	ConfirmWorkStarted() bool
	Finish()
}

var _ stockMethodShape = (*ordinaryStockStream)(nil)

func TestOrdinaryTypedStockStreamCannotFallBackAfterVerifiedControlLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	a, b := ordinaryService{1}, ordinaryService{2}
	s := ordinaryScope{owner: [32]byte{1}, boot: [32]byte{2}, uid: os.Geteuid()}
	p := ordinaryProfile{owner: s.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	if e := initOrdinary(root, p); e != nil {
		t.Fatal(e)
	}
	m, e := openOrdinary(ctx, root, p, s)
	if e != nil {
		t.Fatal(e)
	}
	routeA, routeB := [32]byte{10}, [32]byte{11}
	principalA, principalB := [32]byte{12}, [32]byte{13}
	routes := []ordinaryAuthorityRoute{{routeA, a, principalA}, {routeB, b, principalB}}
	digest, e := ordinaryAuthorityRoutesSeal(routes)
	if e != nil {
		t.Fatal(e)
	}
	pins := ordinaryAuthorityPins{s, [32]byte{14}, p.manifest, p.helper, digest}
	controlA, loss := context.WithCancel(ctx)
	defer loss()
	ca := &ordinaryControlEvidence{principalA, [32]byte{15}, controlA}
	cb := &ordinaryControlEvidence{principalB, [32]byte{16}, ctx}
	replacement := &ordinaryControlEvidence{principalA, [32]byte{17}, ctx}
	clone := &ordinaryControlEvidence{principalA, [32]byte{15}, controlA}
	verify := func(c *ordinaryControlEvidence) bool { return c == ca || c == cb || c == replacement || c == clone }
	authority, e := newOrdinaryAuthority(m, pins, pins, routes, verify)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := authority.bindStock(routeA, nil); e == nil {
		t.Fatal("missing verified control accepted")
	}
	if _, e := authority.bindStock(routeA, cb); e == nil {
		t.Fatal("other approved connector substituted")
	}
	// The immutable roster is copied before the helper can access admission.
	routes[0] = ordinaryAuthorityRoute{routeA, b, principalB}
	approval, e := authority.approveStockBinding(routeA, ca)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := authority.resolveStockBinding(approval, clone); e == nil {
		t.Fatal("another verified instance with identical stamps consumed the reviewed binding")
	}
	if _, e := authority.resolveStockBinding(nil, ca); e == nil {
		t.Fatal("missing approved binding resolved")
	}
	if _, e := (&ordinaryAuthority{}).resolveStockBinding(approval, ca); e == nil {
		t.Fatal("approval transferred between authorities")
	}
	admitA, e := authority.resolveStockBinding(approval, ca)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := authority.resolveStockBinding(approval, ca); e == nil {
		t.Fatal("reviewed registration was consumed twice")
	}
	admitB, e := authority.bindStock(routeB, cb)
	if e != nil {
		t.Fatal(e)
	}
	pair := func() (net.Conn, net.Conn) {
		x, y := net.Pipe()
		t.Cleanup(func() { x.Close(); y.Close() })
		return x, y
	}
	frontA, _ := pair()
	frontB, _ := pair()
	workA, _ := pair()
	workB, _ := pair()
	ua, e := admitA(frontA)
	if e != nil {
		t.Fatal(e)
	}
	ub, e := admitB(frontB)
	if e != nil {
		t.Fatal(e)
	}
	var sa, sb stockMethodShape = ua, ub
	if !sa.Current() || !sb.Current() {
		t.Fatal("typed authority did not admit exact routes")
	}
	loss()
	if _, e := authority.resolveStockBinding(approval, ca); e == nil {
		t.Fatal("expired control resolved an old approval")
	}
	if sa.Current() || !sb.Current() {
		t.Fatal("wrong live control invalidated")
	}
	if e := startOwnedWork(workA, sa.StartWork, func() error { t.Fatal("stale control started real callback"); return nil }); e == nil {
		t.Fatal("stale work admitted")
	}
	starts := 0
	if e := startOwnedWork(workB, sb.StartWork, func() error { starts++; return nil }); e != nil || starts != 1 {
		t.Fatal("B did not start exactly once")
	}
	if _, e := authority.bindStock(routeA, replacement); e == nil {
		t.Fatal("same route silently rebound within listener generation")
	}
	newFront, _ := pair()
	if _, e := admitA(newFront); e == nil {
		t.Fatal("old authority gained a new session")
	}
	sa.Finish()
	sa.Finish()
	sb.Finish()
	if sa.Current() || sb.Current() {
		t.Fatal("finished stream remained active")
	}
	if e := m.close(ctx); e != nil {
		t.Fatal(e)
	}
}

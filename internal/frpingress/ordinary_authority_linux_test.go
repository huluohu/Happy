//go:build linux

package frpingress

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestOrdinaryAuthorityUsesOnlyExactIndependentPinsAndLiveControl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	a, b := ordinaryService{1}, ordinaryService{2}
	s := ordinaryScope{owner: [32]byte{1}, boot: [32]byte{2}, uid: os.Geteuid()}
	profile := ordinaryProfile{owner: s.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	if e := initOrdinary(root, profile); e != nil {
		t.Fatal(e)
	}
	m, e := openOrdinary(ctx, root, profile, s)
	if e != nil {
		t.Fatal(e)
	}
	routeA, routeB := [32]byte{11}, [32]byte{12}
	principal := [32]byte{14}
	routes := []ordinaryAuthorityRoute{{routeA, a, principal}, {routeB, b, principal}}
	d, e := ordinaryAuthorityRoutesSeal(routes)
	if e != nil {
		t.Fatal(e)
	}
	pins := ordinaryAuthorityPins{s, [32]byte{5}, profile.manifest, profile.helper, d}
	live, lose := context.WithCancel(ctx)
	defer lose()
	evidence := &ordinaryControlEvidence{principal: [32]byte{14}, generation: [32]byte{15}, live: live}
	// The fixture's independent launcher recognises only one live installed
	// control instance; the caller cannot nominate a principal by its strings.
	verify := func(x *ordinaryControlEvidence) bool { return x == evidence && live.Err() == nil }
	for i := 0; i < 5; i++ {
		changed := pins
		switch i {
		case 0:
			changed.scope.owner[0]++
		case 1:
			changed.scope.boot[0]++
		case 2:
			changed.installation[0]++
		case 3:
			changed.helper[0]++
		case 4:
			changed.routes[0]++
		}
		if _, e := newOrdinaryAuthority(m, pins, changed, routes, verify); e == nil {
			t.Fatalf("changed pin %d accepted", i)
		}
	}
	if _, e := newOrdinaryAuthority(m, pins, pins, routes, nil); e == nil {
		t.Fatal("absent independent authenticator accepted")
	}
	forgedRoster := append([]ordinaryAuthorityRoute(nil), routes...)
	forgedRoster[0].principal[0]++
	if _, e := newOrdinaryAuthority(m, pins, pins, forgedRoster, verify); e == nil {
		t.Fatal("unapproved route principal accepted")
	}
	auth, e := newOrdinaryAuthority(m, pins, pins, routes, verify)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := newOrdinaryAuthority(m, pins, pins, routes, verify); e == nil {
		t.Fatal("second authority would reset route one-shot state")
	}
	clone := *evidence
	if _, e := auth.bind(routeA, &clone); e == nil {
		t.Fatal("same labels without live instance accepted")
	}
	if _, e := auth.bind(routeA, nil); e == nil {
		t.Fatal("absent control accepted")
	}
	if _, e := auth.bind([32]byte{99}, evidence); e == nil {
		t.Fatal("unapproved route accepted")
	}
	admitA, e := auth.bind(routeA, evidence)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e := m.beginRetire(ctx, s, a, 1, [32]byte{99}); !errors.Is(e, ErrRetirementStale) {
		t.Fatalf("service-only request bypassed independently bound current control: %v", e)
	}
	if _, e := auth.bind(routeA, evidence); e == nil {
		t.Fatal("same control generation rebound the same route")
	}
	admitB, e := auth.bind(routeB, evidence)
	if e != nil {
		t.Fatal(e)
	}
	pair := func() (net.Conn, net.Conn) {
		x, y := net.Pipe()
		t.Cleanup(func() { x.Close(); y.Close() })
		return x, y
	}
	xa, _ := pair()
	xb, _ := pair()
	la, lb := admitA(xa), admitB(xb)
	if la == nil || lb == nil {
		t.Fatal("approved exact routes did not admit")
	}
	la.finish()
	lb.finish()
	lose()
	ne, _ := pair()
	if admitA(ne) != nil || admitB(ne) != nil {
		t.Fatal("stale control capability admitted new sessions")
	}
	if e := m.close(ctx); e != nil {
		t.Fatal(e)
	}
}

func TestOrdinaryGenerationReviewCannotRetireFreshAOrChangeOriginalB(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a, b := ordinaryService{1}, ordinaryService{2}
	s := ordinaryScope{owner: [32]byte{1}, boot: [32]byte{2}, uid: os.Geteuid()}
	profile := ordinaryProfile{owner: s.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	if err := initOrdinary(root, profile); err != nil {
		t.Fatal(err)
	}
	ra, rb := [32]byte{11}, [32]byte{12}
	routes := []ordinaryAuthorityRoute{{ra, a, [32]byte{21}}, {rb, b, [32]byte{22}}}
	seal, err := ordinaryAuthorityRoutesSeal(routes)
	if err != nil {
		t.Fatal(err)
	}
	open := func(g byte) (*ordinaryManager, *ordinaryAuthority, *ordinaryControlEvidence, *ordinaryControlEvidence) {
		m, e := openOrdinary(ctx, root, profile, s)
		if e != nil {
			t.Fatal(e)
		}
		ca := &ordinaryControlEvidence{principal: routes[0].principal, generation: [32]byte{g}, live: ctx}
		cb := &ordinaryControlEvidence{principal: routes[1].principal, generation: [32]byte{g, 1}, live: ctx}
		pins := ordinaryAuthorityPins{s, [32]byte{5}, profile.manifest, profile.helper, seal}
		auth, e := newOrdinaryAuthority(m, pins, pins, routes, func(x *ordinaryControlEvidence) bool { return x == ca || x == cb })
		if e != nil {
			t.Fatal(e)
		}
		return m, auth, ca, cb
	}
	old, oldAuth, oldA, oldB := open(31)
	if _, err := oldAuth.bind(ra, oldA); err != nil {
		t.Fatal(err)
	}
	oldAdmitB, err := oldAuth.bind(rb, oldB)
	if err != nil {
		t.Fatal(err)
	}
	oldFront, oldPeer := net.Pipe()
	defer oldFront.Close()
	defer oldPeer.Close()
	oldLease := oldAdmitB(oldFront)
	if oldLease == nil {
		t.Fatal("old B not admitted")
	}
	oldBack, oldTarget := net.Pipe()
	defer oldBack.Close()
	defer oldTarget.Close()
	if oldLease.startWork(oldBack, func() error { return nil }) != nil || !oldLease.confirmStarted() {
		t.Fatal("old B work endpoint not attached")
	}
	request := [32]byte{66}
	stale, err := oldAuth.reviewGeneration(ra, rb, oldLease, 1, request)
	if err != nil {
		t.Fatal(err)
	}
	oldLease.finish()
	if err := old.close(ctx); err != nil {
		t.Fatal(err)
	}
	s.boot[0]++
	m, auth, ca, cb := open(32)
	defer m.close(ctx)
	admitA, err := auth.bind(ra, ca)
	if err != nil {
		t.Fatal(err)
	}
	admitB, err := auth.bind(rb, cb)
	if err != nil {
		t.Fatal(err)
	}
	af, ap := net.Pipe()
	defer af.Close()
	defer ap.Close()
	bf, bp := net.Pipe()
	defer bf.Close()
	defer bp.Close()
	la, lb := admitA(af), admitB(bf)
	if la == nil || lb == nil {
		t.Fatal("fresh A and original B failed to admit")
	}
	defer la.finish()
	defer lb.finish()
	if _, err := auth.reviewGeneration(ra, rb, la, 1, request); !errors.Is(err, ErrRetirementStale) {
		t.Fatal("A admitted as its own sibling witness")
	}
	if _, err := auth.reviewGeneration(ra, rb, lb, 1, request); !errors.Is(err, ErrRetirementStale) {
		t.Fatal("B without admitted work was treated as a joined sibling")
	}
	bBack, bTarget := net.Pipe()
	defer bBack.Close()
	defer bTarget.Close()
	if lb.startWork(bBack, func() error {
		if _, err := auth.reviewGeneration(ra, rb, lb, 1, request); !errors.Is(err, ErrRetirementStale) {
			t.Fatal("attached but unsettled B work was offered as an original joined witness")
		}
		return nil
	}) != nil {
		t.Fatal("B work endpoint not attached")
	}
	if _, err := auth.reviewGeneration(ra, rb, lb, 1, request); !errors.Is(err, ErrRetirementStale) {
		t.Fatal("inner callback return alone allowed B admission")
	}
	if !lb.confirmStarted() {
		t.Fatal("outer accepted B work did not become current")
	}
	fresh, err := auth.reviewGeneration(ra, rb, lb, 1, request)
	if err != nil {
		t.Fatal(err)
	}
	writeRead := func(out, in net.Conn, want byte) {
		_ = out.SetDeadline(time.Now().Add(time.Second))
		_ = in.SetDeadline(time.Now().Add(time.Second))
		result := make(chan error, 1)
		go func() { _, e := out.Write([]byte{want}); result <- e }()
		var got [1]byte
		if _, e := io.ReadFull(in, got[:]); e != nil || got[0] != want {
			t.Fatalf("same endpoint I/O failed: %v", e)
		}
		if e := <-result; e != nil {
			t.Fatal(e)
		}
	}
	if _, _, err := m.beginReviewedRetire(ctx, s, a, 1, request, stale); !errors.Is(err, ErrRetirementStale) {
		t.Fatalf("old-generation review retired newly authenticated A: %v", err)
	}
	if _, _, err := m.beginReviewedRetire(ctx, s, b, 1, request, fresh); !errors.Is(err, ErrRetirementStale) {
		t.Fatalf("A review applied to B: %v", err)
	}
	writeRead(af, ap, 73)
	writeRead(bf, bp, 74)
	// A new B stream on the exact same authenticated control is not the old B.
	lb.finish()
	rf, rp := net.Pipe()
	defer rf.Close()
	defer rp.Close()
	replacement := admitB(rf)
	if replacement == nil {
		t.Fatal("fresh B stream on same control was refused")
	}
	defer replacement.finish()
	work, target := net.Pipe()
	defer work.Close()
	defer target.Close()
	if replacement.startWork(work, func() error { return nil }) != nil || !replacement.confirmStarted() {
		t.Fatal("replacement B work endpoint not attached")
	}
	writeRead(rf, rp, 79)
	writeRead(work, target, 81)
	if _, _, err := m.beginReviewedRetire(ctx, s, a, 1, request, fresh); !errors.Is(err, ErrRetirementStale) {
		t.Fatalf("retired A after original sibling was replaced: %v", err)
	}
	writeRead(af, ap, 80)
	fresh, err = auth.reviewGeneration(ra, rb, replacement, 1, request)
	if err != nil {
		t.Fatal(err)
	}
	result, done, err := m.beginReviewedRetire(ctx, s, a, 1, request, fresh)
	if err != nil || !result.durable {
		t.Fatalf("fresh review did not retire A: %+v %v", result, err)
	}
	_ = ap.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := ap.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("A original did not close: %v", err)
	}
	la.finish()
	result, err = m.completeRetire(ctx, s, result, done)
	if err != nil || !result.drained || !result.siblingObserved {
		t.Fatalf("scoped A did not drain: %+v %v", result, err)
	}
	writeRead(rf, rp, 75)
	writeRead(rp, rf, 76)
	writeRead(work, target, 83)
	writeRead(target, work, 84)
	// A still has a durable-and-drained fact, but that receipt cannot be
	// reused later to claim live B observation after its exact lease ends.
	replacement.finish()
	rechecked, err := m.completeRetire(ctx, s, result, done)
	if !errors.Is(err, ErrRetirementUnconfirmed) || !rechecked.durable || !rechecked.drained || rechecked.siblingObserved {
		t.Fatalf("later B loss changed A facts or claimed original sibling: %+v %v", rechecked, err)
	}
	if _, _, err := m.beginReviewedRetire(ctx, s, a, 1, request, fresh); !errors.Is(err, ErrRetirementStale) {
		t.Fatal("same request replayed")
	}
}

//go:build linux && happy_managed_stcp_owner

package frpingress

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestManagedSTCPApprovedRestartKeepsRetiredServiceClosed(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*3)
	defer cancel()
	scope := ordinaryScope{owner: [32]byte{1}, boot: [32]byte{2}, uid: os.Geteuid()}
	a, b := ordinaryService{1}, ordinaryService{2}
	p := ordinaryProfile{owner: scope.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	req := [32]byte{5}
	if err := initOrdinary(root, p); err != nil {
		t.Fatal(err)
	}
	m, err := openOrdinary(ctx, root, p, scope)
	if err != nil {
		t.Fatal(err)
	}
	if used, ok := approvedStartRecord(p, m.current, a, req, 1); !ok || used {
		t.Fatal("clean start was not live")
	}
	if _, err = m.retire(ctx, scope, a, 1, req); err != nil {
		t.Fatal(err)
	}
	if err = m.close(ctx); err != nil {
		t.Fatal(err)
	}
	scope.boot[1]++
	reopened, err := openOrdinary(ctx, root, p, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close(ctx)
	if used, ok := approvedStartRecord(p, reopened.current, a, req, 1); !ok || !used {
		t.Fatal("exact committed retirement blocked sibling restart")
	}
	if _, ok := approvedStartRecord(p, reopened.current, b, req, 1); ok {
		t.Fatal("reused receipt on sibling")
	}
	if _, ok := approvedStartRecord(p, reopened.current, a, [32]byte{6}, 1); ok {
		t.Fatal("unrelated approval allowed")
	}
	if _, ok := approvedStartRecord(p, reopened.current, a, req, 2); ok {
		t.Fatal("retirement made actionable again")
	}
	front, peer := net.Pipe()
	defer front.Close()
	defer peer.Close()
	if reopened.admit(ctx, scope, a, front) != nil {
		t.Fatal("retired A came back")
	}
	sibling := reopened.admit(ctx, scope, b, front)
	if sibling == nil {
		t.Fatal("B unavailable after re-open")
	}
	defer sibling.finish()
}

// The same approved.json remains valid across a restart. The choice made by
// this owner at review, however, must not follow a different ledger at launch.
func TestManagedStartPinsReviewedDecisionThroughLockedOpen(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx := context.Background()
	scope := ordinaryScope{owner: [32]byte{1}, boot: [32]byte{2}, uid: os.Geteuid()}
	a, b := ordinaryService{1}, ordinaryService{2}
	p := ordinaryProfile{owner: scope.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	req := [32]byte{5}
	if err := initOrdinary(root, p); err != nil {
		t.Fatal(err)
	}
	check := func(want managedStartMode) {
		t.Helper()
		m, err := openOrdinary(ctx, root, p, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer m.close(ctx)
		for _, mode := range []managedStartMode{0, startEnrolled, startResume, 255} {
			if mode.accepts(p, m.current, a, req, 1) != (mode == want) {
				t.Fatalf("mode %d against ledger for %d", mode, want)
			}
		}
		if want == startEnrolled {
			if _, err := m.retire(ctx, scope, a, 1, req); err != nil {
				t.Fatal(err)
			}
		} else if want.accepts(p, m.current, b, req, 1) ||
			want.accepts(p, m.current, a, [32]byte{7}, 1) ||
			want.accepts(p, m.current, a, req, 2) {
			t.Fatal("resume accepted unrelated retirement")
		}
	}
	check(startEnrolled)
	scope.boot[1]++
	check(startResume)
	if reviewedStartMode("resume") != startResume || reviewedStartMode("enrolled") != startEnrolled ||
		reviewedStartMode("bound").valid() || reviewedStartMode("").valid() {
		t.Fatal("a start requires an explicit review state")
	}
}

// The retained control and the stock join are local fixtures. The manager,
// ledger, route approvals, stream admission and work phases are production.
func TestManagedResumeRebindsOnlyTheSurvivingDataPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	scope := ordinaryScope{owner: [32]byte{1}, boot: [32]byte{2}, uid: os.Geteuid()}
	a, b := ordinaryService{1}, ordinaryService{2}
	profile := ordinaryProfile{owner: scope.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	request := [32]byte{5}
	if err := initOrdinary(root, profile); err != nil {
		t.Fatal(err)
	}
	first, err := openOrdinary(ctx, root, profile, scope)
	if err != nil {
		t.Fatal(err)
	}
	rows := []ordinaryAuthorityRoute{{[32]byte{6}, a, [32]byte{7}}, {[32]byte{8}, b, [32]byte{9}}}
	roster, err := ordinaryAuthorityRoutesSeal(rows)
	if err != nil {
		t.Fatal(err)
	}
	bind := func(m *ordinaryManager, generation byte) (*ordinaryAuthority, *ordinaryControlEvidence, *ordinaryControlEvidence) {
		t.Helper()
		pins := ordinaryAuthorityPins{scope, [32]byte{10}, profile.manifest, profile.helper, roster}
		ca := &ordinaryControlEvidence{rows[0].principal, [32]byte{generation, 1}, ctx}
		cb := &ordinaryControlEvidence{rows[1].principal, [32]byte{generation, 2}, ctx}
		auth, err := newOrdinaryAuthority(m, pins, pins, rows, func(c *ordinaryControlEvidence) bool { return c == ca || c == cb })
		if err != nil {
			t.Fatal(err)
		}
		return auth, ca, cb
	}
	pair := func() (net.Conn, net.Conn) {
		left, right := net.Pipe()
		end, _ := ctx.Deadline()
		left.SetDeadline(end)
		right.SetDeadline(end)
		t.Cleanup(func() { left.Close(); right.Close() })
		return left, right
	}
	old, prevA, prevB := bind(first, 1)
	if _, err := old.bindStock(rows[0].route, prevA); err != nil {
		t.Fatal(err)
	}
	previous, err := old.approveStockBinding(rows[1].route, prevB)
	if err != nil {
		t.Fatal(err)
	}
	admitPrevious, err := old.resolveStockBinding(previous, prevB)
	if err != nil {
		t.Fatal(err)
	}
	prevFront, _ := pair()
	prevWork, _ := pair()
	original, err := admitPrevious(prevFront)
	if err != nil {
		t.Fatal(err)
	}
	if err = original.StartWork(prevWork, func() error { return nil }); err != nil || !original.ConfirmWorkStarted() {
		t.Fatalf("missing original B: %v", err)
	}
	review, err := old.reviewPipeTarget(a, 1, request)
	if err != nil {
		t.Fatal(err)
	}
	pending, done, err := first.beginReviewedRetire(ctx, scope, a, 1, request, review)
	if err != nil {
		t.Fatal(err)
	}
	complete, err := first.completeRetire(ctx, scope, pending, done)
	if err != nil || !complete.drained || !complete.siblingObserved || !complete.durable {
		t.Fatalf("unconfirmed original retirement: %v", err)
	}
	original.Finish()
	if err = first.close(ctx); err != nil {
		t.Fatal(err)
	}
	// The pinned bootstrap is byte-identical, including its Boot value.
	// Only the manager, registry and verified control instances are new.
	resumed, err := openOrdinary(ctx, root, profile, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.close(ctx)
	if !startResume.accepts(profile, resumed.current, a, request, 1) || startEnrolled.accepts(profile, resumed.current, a, request, 1) {
		t.Fatal("reopened ledger did not require the reviewed resume decision")
	}
	auth, ca, cb := bind(resumed, 2)
	if _, err := auth.resolveStockBinding(previous, prevB); err == nil {
		t.Fatal("old registration survived helper replacement")
	}
	oldFront, _ := pair()
	if stale, err := admitPrevious(oldFront); err == nil || stale != nil {
		if stale != nil {
			stale.Finish()
		}
		t.Fatal("closed manager retained B admission")
	}
	// Keep the original two-route roster and verified A identity. A must
	// fail at proxy registration, not just when its first visitor arrives.
	denied := func() {
		t.Helper()
		approval, err := auth.approveStockBinding(rows[0].route, ca)
		if err != nil {
			t.Fatal(err)
		}
		if admit, err := auth.resolveStockBinding(approval, ca); err != ErrRetirementUnavailable || admit != nil {
			t.Fatalf("retired A reached stock registration after resume: %v", err)
		}
		if _, used := auth.used[rows[0].route]; used {
			t.Fatal("rejected A acquired a control slot")
		}
		aFront, _ := pair()
		if lease := resumed.admit(ctx, scope, a, aFront); lease != nil {
			lease.finish()
			t.Fatal("a retired route admitted a visitor after resume")
		}
	}
	denied()
	approval, err := auth.approveStockBinding(rows[1].route, cb)
	if err != nil {
		t.Fatal(err)
	}
	admitB, err := auth.resolveStockBinding(approval, cb)
	if err != nil {
		t.Fatal(err)
	}
	front, visitor := pair()
	work, backend := pair()
	stream, err := admitB(front)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Finish()
	started := 0
	if err := stream.StartWork(work, func() error { started++; return nil }); err != nil || started != 1 || !stream.ConfirmWorkStarted() {
		t.Fatalf("B did not start: %v", err)
	}
	go io.Copy(work, front)
	go io.Copy(front, work)
	send := func(out, in net.Conn, payload string) {
		t.Helper()
		done := make(chan error, 1)
		go func() { _, err := io.WriteString(out, payload); done <- err }()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(in, got); err != nil || string(got) != payload {
			t.Fatalf("B payload %q: %v", got, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	send(visitor, backend, "B after resume")
	denied()
	send(backend, visitor, "B response")
	if !stream.Current() {
		t.Fatal("sibling lost after refused A")
	}
}

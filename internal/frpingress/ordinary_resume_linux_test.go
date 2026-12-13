//go:build linux && happy_managed_stcp_owner

package frpingress

import (
	"context"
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

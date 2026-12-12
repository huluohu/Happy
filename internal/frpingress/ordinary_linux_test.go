//go:build linux

package frpingress

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestOrdinaryRetirementPersistsAndPreservesOriginalSibling(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a, b := ordinaryService{1}, ordinaryService{2}
	scope := ordinaryScope{owner: [32]byte{8}, boot: [32]byte{9}, uid: os.Geteuid()}
	profile := ordinaryProfile{owner: [32]byte{8}, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := openOrdinary(ctx, root, profile, scope); !errors.Is(err, ErrRetirementUnavailable) {
		t.Fatalf("boot treated absence as empty: %v", err)
	}
	if err := initOrdinary(root, profile); err != nil {
		t.Fatal(err)
	}
	m, err := openOrdinary(ctx, root, profile, scope)
	if err != nil {
		t.Fatal(err)
	}
	makePair := func() (net.Conn, net.Conn) {
		left, right := net.Pipe()
		t.Cleanup(func() { left.Close(); right.Close() })
		_ = right.SetDeadline(time.Now().Add(time.Second))
		return left, right
	}
	frontA, clientA := makePair()
	workA, targetA := makePair()
	frontB, clientB := makePair()
	workB, targetB := makePair()
	leaseA := m.admit(ctx, scope, a, frontA)
	leaseB := m.admit(ctx, scope, b, frontB)
	if leaseA == nil || leaseB == nil || !leaseA.attach(ctx, workA) || !leaseB.attach(ctx, workB) {
		t.Fatal("controlled admission failed")
	}
	result := make(chan error, 1)
	request := [32]byte{5}
	go func() {
		proof, err := m.retire(ctx, scope, a, 1, request)
		if err == nil && (!proof.durable || !proof.drained || proof.version != 2 || proof.request != request) {
			err = errors.New("invalid exact retirement receipt")
		}
		result <- err
	}()
	for _, c := range []net.Conn{clientA, targetA} {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("A original endpoint not closed: %v", err)
		}
	}
	select {
	case err := <-result:
		t.Fatalf("receipt before handler completion: %v", err)
	default:
	}
	leaseA.finish()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	extra, _ := makePair()
	if m.admit(ctx, scope, a, extra) != nil {
		t.Fatal("A readmitted")
	}
	for _, pair := range [][2]net.Conn{{frontB, clientB}, {workB, targetB}} {
		sent := make(chan error, 1)
		go func() { _, e := pair[0].Write([]byte{17}); sent <- e }()
		buf := []byte{0}
		if _, err := io.ReadFull(pair[1], buf); err != nil || buf[0] != 17 {
			t.Fatalf("original B abandoned: %v", err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
	}
	leaseB.finish()
	if err := m.close(ctx); err != nil {
		t.Fatal(err)
	}
	scope.boot[0]++
	boot, err := openOrdinary(ctx, root, profile, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer boot.close(ctx)
	if boot.admit(ctx, scope, a, extra) != nil {
		t.Fatal("retired A admitted on restart")
	}
	freshB, _ := makePair()
	fresh := boot.admit(ctx, scope, b, freshB)
	if fresh == nil {
		t.Fatal("B blocked by A tombstone")
	}
	fresh.finish()
	aHistory, aFound := boot.historical(scope.owner, a, request)
	_, bFound := boot.historical(scope.owner, b, request)
	if !aFound || aHistory.ledgerVersion != 2 || aHistory.request != request || bFound {
		t.Fatal("durable evidence not bound to original request and service")
	}
}

func TestOrdinaryRegistryRejectsProfileReplacementAndUnsupportedBounds(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx := context.Background()
	scope := ordinaryScope{owner: [32]byte{8}, boot: [32]byte{9}, uid: os.Geteuid()}
	profile := ordinaryProfile{owner: [32]byte{8}, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{{1}, {2}}}
	invalid := profile
	invalid.services = []ordinaryService{{1}, {1}}
	if err := initOrdinary(root, invalid); !errors.Is(err, ErrRetirementUnavailable) {
		t.Fatalf("duplicate roster accepted: %v", err)
	}
	invalid.services = make([]ordinaryService, ordinaryLimit+1)
	for i := range invalid.services {
		invalid.services[i][0] = byte(i + 1)
	}
	if err := initOrdinary(root, invalid); !errors.Is(err, ErrRetirementUnavailable) {
		t.Fatalf("unsupported roster accepted: %v", err)
	}
	if err := initOrdinary(root, profile); err != nil {
		t.Fatal(err)
	}
	running, err := openOrdinary(ctx, root, profile, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openOrdinary(ctx, root, profile, scope); !errors.Is(err, ErrRetirementUnavailable) {
		t.Fatalf("second owner admitted: %v", err)
	}
	if err := running.close(ctx); err != nil {
		t.Fatal(err)
	}
	replaced := profile
	replaced.helper[0] = 9
	if _, err := openOrdinary(ctx, root, replaced, scope); !errors.Is(err, ErrRetirementUnavailable) {
		t.Fatalf("wrong helper accepted: %v", err)
	}
	if !NamedRetirementUninitialized(root) {
		t.Fatal("ordinary initialization altered named namespace")
	}
	if err := root.WriteFile(ordinaryPending, []byte("simulated torn retirement"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openOrdinary(ctx, root, profile, scope); !errors.Is(err, ErrRetirementUnavailable) {
		t.Fatalf("ordinary boot ignored unresolved durable intent: %v", err)
	}
}

func TestOrdinaryListenerLossAfterIntentBlocksColdOpenWithoutPublishing(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	live, lost := context.WithCancel(context.Background())
	defer lost()
	scope := ordinaryScope{owner: [32]byte{8}, boot: [32]byte{9}, uid: os.Geteuid()}
	a := ordinaryService{1}
	p := ordinaryProfile{owner: scope.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, {2}}}
	if err := initOrdinary(root, p); err != nil {
		t.Fatal(err)
	}
	m, err := openOrdinary(live, root, p, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.lock.Close() })
	m.syncIntent = func(dir *os.File) error {
		if err := dir.Sync(); err != nil {
			return err
		}
		lost()
		return nil
	}
	receipt, err := m.retire(context.Background(), scope, a, 1, [32]byte{6})
	if !errors.Is(err, ErrRetirementUnconfirmed) || receipt.durable || receipt.drained || ordinaryPendingAbsent(root) {
		t.Fatalf("lost listener committed or lost sentinel: %+v %v", receipt, err)
	}
	binding, _ := p.binding()
	record, err := readOrdinary(root, binding, 2)
	if err != nil || record.Version != 1 || record.Retired[0] != "" {
		t.Fatalf("listener loss still published retirement: %+v %v", record, err)
	}
	// Simulate process exit by dropping its exclusive lock; the durable
	// pending marker, not the in-memory uncertainty flag, blocks cold boot.
	if err := m.lock.Close(); err != nil {
		t.Fatal(err)
	}
	scope.boot[0]++
	if _, err := openOrdinary(context.Background(), root, p, scope); !errors.Is(err, ErrRetirementUnavailable) {
		t.Fatalf("cold boot accepted unresolved pending intent: %v", err)
	}
}

func TestOrdinaryLossAfterCommitCannotReportLiveDrain(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	live, lost := context.WithCancel(context.Background())
	defer lost()
	scope := ordinaryScope{owner: [32]byte{8}, boot: [32]byte{9}, uid: os.Geteuid()}
	a := ordinaryService{1}
	p := ordinaryProfile{owner: scope.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, {2}}}
	if err := initOrdinary(root, p); err != nil {
		t.Fatal(err)
	}
	m, err := openOrdinary(live, root, p, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close(context.Background())
	front, peer := net.Pipe()
	defer peer.Close()
	lease := m.admit(context.Background(), scope, a, front)
	if lease == nil {
		t.Fatal("A not admitted")
	}
	defer lease.finish()
	stale := scope
	stale.boot[0]++
	if _, _, err := m.beginRetire(context.Background(), stale, a, 1, [32]byte{6}); !errors.Is(err, ErrRetirementStale) {
		t.Fatalf("foreign boot accepted: %v", err)
	}
	badUID := scope
	badUID.uid++
	if _, _, err := m.beginRetire(context.Background(), badUID, a, 1, [32]byte{6}); !errors.Is(err, ErrRetirementStale) {
		t.Fatalf("foreign UID accepted: %v", err)
	}
	request := [32]byte{6}
	receipt, done, err := m.beginRetire(context.Background(), scope, a, 1, request)
	if err != nil || !receipt.durable || receipt.drained {
		t.Fatalf("commit incorrectly claims live drain: %+v %v", receipt, err)
	}
	checkCtx, abandon := context.WithCancel(context.Background())
	abandon()
	pendingReceipt, err := m.completeRetire(checkCtx, scope, receipt, done)
	if !errors.Is(err, ErrRetirementUnconfirmed) || !pendingReceipt.durable || pendingReceipt.drained {
		t.Fatalf("pending handler falsely passed drain: %+v %v", pendingReceipt, err)
	}
	lost()
	lease.finish()
	receipt, err = m.completeRetire(context.Background(), scope, receipt, done)
	if !errors.Is(err, ErrRetirementUnconfirmed) || !receipt.durable || receipt.drained {
		t.Fatalf("dead listener published a live receipt: %+v %v", receipt, err)
	}
	if historical, found := m.historical(scope.owner, a, request); !found || historical.ledgerVersion != 2 {
		t.Fatal("exact historical intent missing after live authority was lost")
	}
	if _, found := m.historical([32]byte{7}, a, request); found {
		t.Fatal("different owner read historical receipt")
	}
	if err := m.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, found := m.historical(scope.owner, a, request); found {
		t.Fatal("closed controller still served historical lookup")
	}
}

type refusedOrdinaryClose struct{ net.Conn }

func (r refusedOrdinaryClose) Close() error { return errors.New("controlled close refused") }

func TestOrdinaryRetirementDoesNotClaimDrainWhenOwnedCloseFails(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a, b := ordinaryService{1}, ordinaryService{2}
	scope := ordinaryScope{owner: [32]byte{8}, boot: [32]byte{9}, uid: os.Geteuid()}
	profile := ordinaryProfile{owner: scope.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := initOrdinary(root, profile); err != nil {
		t.Fatal(err)
	}
	m, err := openOrdinary(ctx, root, profile, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer m.lock.Close() // fixture only, no live proof is claimed on failure.
	af, ac := net.Pipe()
	defer af.Close()
	defer ac.Close()
	bf, bc := net.Pipe()
	defer bc.Close()
	leaseA := m.admit(ctx, scope, a, refusedOrdinaryClose{af})
	leaseB := m.admit(ctx, scope, b, bf)
	if leaseA == nil || leaseB == nil {
		t.Fatal("owned admission rejected")
	}
	defer leaseB.finish()
	request := [32]byte{5}
	receipt, done, err := m.beginRetire(ctx, scope, a, 1, request)
	if err != nil || !receipt.durable {
		t.Fatalf("expected durable A decision: %+v %v", receipt, err)
	}
	leaseA.finish()
	select {
	case <-done:
		t.Fatal("A reported drained despite an unresolved owned endpoint close")
	default:
	}
	for _, cp := range [][2]net.Conn{{af, ac}, {bf, bc}} {
		for _, conn := range cp {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
		}
		wrote := make(chan error, 1)
		go func(out net.Conn) { _, err := out.Write([]byte{23}); wrote <- err }(cp[0])
		var got [1]byte
		if _, err := io.ReadFull(cp[1], got[:]); err != nil || got[0] != 23 {
			t.Fatalf("original fixture endpoint not live: %v", err)
		}
		if err := <-wrote; err != nil {
			t.Fatal(err)
		}
	}
	if m.admit(ctx, scope, a, af) != nil {
		t.Fatal("A admitted after durable retirement")
	}
	noWait, stopWait := context.WithCancel(ctx)
	stopWait()
	result, err := m.completeRetire(noWait, scope, receipt, done)
	if !result.durable || result.drained || !errors.Is(err, ErrDrainUnconfirmed) {
		t.Fatalf("wrong A durable/unresolved outcome: %+v %v", result, err)
	}
}

// The first Close models the withdrawal worker still in an owned endpoint's
// Close callback. The finishing handler's separate idempotent Close can
// succeed before the first invocation returns.
type blockedOrdinaryWorkerClose struct {
	net.Conn
	calls   atomic.Int32
	entered chan struct{}
	resume  chan struct{}
}

func (c *blockedOrdinaryWorkerClose) Close() error {
	if c.calls.Add(1) == 1 {
		close(c.entered)
		<-c.resume
	}
	return c.Conn.Close()
}

func TestOrdinaryRetirementWaitsForSeparateWithdrawalCloser(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a, b := ordinaryService{1}, ordinaryService{2}
	scope := ordinaryScope{owner: [32]byte{8}, boot: [32]byte{9}, uid: os.Geteuid()}
	profile := ordinaryProfile{owner: scope.owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := initOrdinary(root, profile); err != nil {
		t.Fatal(err)
	}
	m, err := openOrdinary(ctx, root, profile, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer m.lock.Close()
	af, ac := net.Pipe()
	defer af.Close()
	defer ac.Close()
	bf, bc := net.Pipe()
	defer bf.Close()
	defer bc.Close()
	blocked := &blockedOrdinaryWorkerClose{Conn: af, entered: make(chan struct{}), resume: make(chan struct{})}
	released := false
	defer func() {
		if !released {
			close(blocked.resume)
		}
	}()
	leaseA := m.admit(ctx, scope, a, blocked)
	leaseB := m.admit(ctx, scope, b, bf)
	if leaseA == nil || leaseB == nil {
		t.Fatal("owned admission rejected")
	}
	defer leaseB.finish()
	receipt, done, err := m.beginRetire(ctx, scope, a, 1, [32]byte{5})
	if err != nil || !receipt.durable {
		t.Fatalf("expected durable A decision: %+v %v", receipt, err)
	}
	select {
	case <-blocked.entered:
	case <-ctx.Done():
		t.Fatal("forced closer did not enter")
	}
	leaseA.finish()
	_ = ac.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := ac.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("handler Close did not close original A endpoint: %v", err)
	}
	select {
	case <-done:
		t.Fatal("A reported drained before withdrawal closer settled")
	default:
	}
	if len(m.admissions) != 2 {
		t.Fatal("A resource ownership dropped while closer was outstanding")
	}
	_ = bf.SetDeadline(time.Now().Add(time.Second))
	_ = bc.SetDeadline(time.Now().Add(time.Second))
	send := make(chan error, 1)
	go func() { _, err := bf.Write([]byte{24}); send <- err }()
	var buf [1]byte
	if _, err := io.ReadFull(bc, buf[:]); err != nil || buf[0] != 24 {
		t.Fatalf("original B unavailable: %v", err)
	}
	if err := <-send; err != nil {
		t.Fatal(err)
	}
	close(blocked.resume)
	released = true
	result, err := m.completeRetire(ctx, scope, receipt, done)
	if err != nil || !result.durable || !result.drained || len(m.admissions) != 1 {
		t.Fatalf("wrong settled receipt: %+v, %v, admissions=%d", result, err, len(m.admissions))
	}
}

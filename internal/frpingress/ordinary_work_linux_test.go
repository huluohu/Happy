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

func TestOrdinaryStockCallbackSettlesBeforeRetireAcknowledgement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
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
	pair := func() (net.Conn, net.Conn) {
		x, y := net.Pipe()
		t.Cleanup(func() { x.Close(); y.Close() })
		if dl, ok := ctx.Deadline(); ok {
			y.SetDeadline(dl)
		}
		return x, y
	}
	fa, ca := pair()
	wa, ta := pair()
	fb, cb := pair()
	wb, tb := pair()
	la, lb := m.admit(ctx, s, a, fa), m.admit(ctx, s, b, fb)
	if la == nil || lb == nil || !la.workCurrent() || !lb.workCurrent() {
		t.Fatal("private sessions not current")
	}
	if e := startOwnedWork(wb, lb.startWork, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
	joined := make(chan error, 1)
	go func() { _, e := io.Copy(wb, fb); joined <- e }()
	relay := func(mark byte) {
		wrote := make(chan error, 1)
		go func() { _, e := cb.Write([]byte{mark}); wrote <- e }()
		p := []byte{0}
		if _, e := io.ReadFull(tb, p); e != nil || p[0] != mark {
			t.Fatalf("original B relay failed: %x %v", p, e)
		}
		if e := <-wrote; e != nil {
			t.Fatal(e)
		}
	}
	relay(12)
	entered := make(chan struct{})
	writeReturned := make(chan error, 1)
	settle := make(chan struct{})
	aDone := make(chan error, 1)
	go func() {
		e := startOwnedWork(wa, la.startWork, func() error {
			close(entered)
			_, e := wa.Write([]byte{92})
			writeReturned <- e
			<-settle // represent the vendor callback's final work before returning.
			return e
		})
		la.finish()
		aDone <- e
	}()
	<-entered
	req := [32]byte{9}
	seal := ordinaryPipeSeal(s, a, 1, req)
	inR, inW, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer inR.Close()
	defer inW.Close()
	outR, outW, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer outR.Close()
	defer outW.Close()
	ack := make(chan error, 1)
	go func() {
		defer outW.Close()
		ack <- serveOrdinaryRetirePipe(ctx, m, s, a, 1, req, inR, outW)
	}()
	if _, e := inW.Write(seal[:]); e != nil {
		t.Fatal(e)
	}
	if e := inW.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := ca.Read(make([]byte, 1)); !errors.Is(e, io.EOF) {
		t.Fatalf("A front not closed: %v", e)
	}
	if e := <-writeReturned; e == nil {
		t.Fatal("retired A callback send succeeded")
	}
	if _, e := ta.Read(make([]byte, 1)); !errors.Is(e, io.EOF) {
		t.Fatalf("A original work transport not closed: %v", e)
	}
	if la.workCurrent() || !lb.workCurrent() {
		t.Fatal("wrong logical scope fenced")
	}
	select {
	case v := <-ack:
		t.Fatalf("receipt before callback finished: %v", v)
	default:
	}
	relay(13)
	close(settle)
	if e := <-aDone; !errors.Is(e, errOwnedWorkStart) {
		t.Fatalf("stock callback failed incorrectly: %v", e)
	}
	if e := <-ack; e != nil {
		t.Fatal(e)
	}
	receipt := ordinaryPipeReceipt(seal, 2)
	raw, e := io.ReadAll(io.LimitReader(outR, 41))
	if e != nil || string(raw) != string(receipt[:]) {
		t.Fatalf("invalid exact pipe receipt after stock callback settlement: %x %v", raw, e)
	}
	relay(14)
	lb.finish()
	<-joined
	if e := m.close(ctx); e != nil {
		t.Fatal(e)
	}
}

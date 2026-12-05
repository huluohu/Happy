package core

import (
	"context"
	"testing"
	"time"
)

func TestFreshAdmissionRetireRejectsAndJoins(t *testing.T) {
	gate, e := newFreshAdmission("owned-generation", time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	lease, e := gate.acquire(context.Background(), "owned-generation")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = gate.acquire(context.Background(), "other-generation"); e == nil {
		t.Fatal("wrong source generation admitted")
	}
	gate.retire()
	if _, e = gate.acquire(context.Background(), "owned-generation"); e == nil {
		t.Fatal("retired gate admitted")
	}
	select {
	case <-lease.ctx.Done():
	default:
		t.Fatal("retire did not cancel admitted work")
	}
	joined := make(chan struct{})
	go func() { gate.join(); close(joined) }()
	select {
	case <-joined:
		t.Fatal("join returned before admitted work released")
	default:
	}
	lease.release()
	lease.release()
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("join hung")
	}
}
func TestFreshAdmissionContextAndDeadline(t *testing.T) {
	if _, e := newFreshAdmission("", time.Now().Add(time.Minute)); e == nil {
		t.Fatal("empty generation")
	}
	if _, e := newFreshAdmission("generation", time.Now().Add(-time.Second)); e == nil {
		t.Fatal("expired generation")
	}
	gate, e := newFreshAdmission("generation", time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	defer gate.retire()
	defer gate.join()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = gate.acquire(ctx, "generation"); e == nil {
		t.Fatal("cancelled request admitted")
	}
	ctx, cancel = context.WithCancel(context.Background())
	lease, e := gate.acquire(ctx, "generation")
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case <-lease.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("caller cancellation not linked")
	}
	lease.release()
}
func TestFreshAdmissionRetireVersusManyAcquires(t *testing.T) {
	gate, e := newFreshAdmission("generation", time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{}, 32)
	for i := 0; i < 32; i++ {
		go func() {
			if l, e := gate.acquire(context.Background(), "generation"); e == nil {
				l.release()
			}
			done <- struct{}{}
		}()
	}
	gate.retire()
	gate.join()
	for i := 0; i < 32; i++ {
		<-done
	}
	for i := 0; i < 10; i++ {
		if l, e := gate.acquire(context.Background(), "generation"); e == nil {
			l.release()
			t.Fatal("late acquire")
		}
	}
}

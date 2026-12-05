package rclonemanager

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestReviewRevisionFramingCollisionAllowsStaleCopy(t *testing.T) {
	m, _ := setup(t)
	first, _ := m.CreateResource()
	replacement, _ := m.CreateResource()
	destination, _ := m.CreateResource()
	if e := m.Import(first, "a", bytes.NewBufferString("b\x000\x00Y")); e != nil {
		t.Fatal(e)
	}
	if e := m.Import(replacement, "a", bytes.NewReader(nil)); e != nil {
		t.Fatal(e)
	}
	if e := m.Import(replacement, "b", bytes.NewBufferString("Y")); e != nil {
		t.Fatal(e)
	}
	before, e := m.revision(first)
	if e != nil {
		t.Fatal(e)
	}
	different, e := m.revision(replacement)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("one-file tree revision=%s; different two-file tree revision=%s", before, different)
	p, e := m.Preview(context.Background(), Request{Operation: Copy, Source: first, Destination: destination}, "owner-approved")
	if e != nil {
		t.Fatal(e)
	}
	// A separately approved normal typed operation changes the original source;
	// no direct host path mutation or hostile filesystem race is used.
	run(t, m, Request{Operation: Sync, Source: replacement, Destination: first, AllowDelete: true})
	h, e := m.Execute(context.Background(), p.ID, Approval{Digest: p.Digest, Binding: "owner-approved"}, "old-preview")
	if errors.Is(e, ErrConflict) {
		return
	}
	if e != nil {
		t.Fatalf("unexpected stale result %v", e)
	}
	r, e := m.Wait(context.Background(), h.JobID)
	if e != nil {
		t.Fatal(e)
	}
	t.Fatalf("stale approved one-file source accepted after typed Sync changed it to two files: status=%s verified=%v", r.Status, r.ResultVerified)
}
func TestReviewConcurrentCloseMustAwaitWorkers(t *testing.T) {
	m := bare(t)
	m.life, m.stop = context.WithCancel(context.Background())
	release := make(chan struct{})
	m.workers.Add(1)
	go func() { defer m.workers.Done(); <-release }()
	first := make(chan error, 1)
	go func() { first <- m.Close() }()
	defer func() { close(release); <-first }()
	deadline := time.Now().Add(time.Second)
	for {
		m.mu.Lock()
		closed := m.closed
		m.mu.Unlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first Close did not start")
		}
		time.Sleep(time.Millisecond)
	}
	second := make(chan error, 1)
	go func() { second <- m.Close() }()
	select {
	case e := <-second:
		t.Fatalf("concurrent Close returned %v before admitted worker joined", e)
	case <-time.After(50 * time.Millisecond):
	}
}

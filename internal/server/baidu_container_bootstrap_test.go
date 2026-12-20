package server

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

func TestOwnedBaiduContainerBootstrap(t *testing.T) {
	now := time.Unix(600, 0)
	const owner, other = "owning-fixture", "replacement-fixture"
	ready, err := cloudstorage.NewBaiduDirectoryBrowser("owned-app", "owned-secret", "http://127.0.0.1:8902/baidu/oauth", "/owned")
	if err != nil {
		t.Fatal(err)
	}
	b := new(baiduContainerBootstrap)
	ticket, ok := b.begin(owner, now)
	if !ok || len(ticket) != 43 || b.take(owner, now) != nil {
		t.Fatal("fresh unconfigured state is not a grant")
	}
	if _, ok := b.begin(other, now); ok {
		t.Fatal("another owner replaced an unexpired selection")
	}
	if b.stage(strings.Repeat("X", 43), ready, now) || b.stage(ticket, nil, now) || !b.stage(ticket, ready, now) {
		t.Fatal("material did not require one exact private selection")
	}
	b.retire(other)
	if b.take(other, now) != nil || b.stage(ticket, ready, now) {
		t.Fatal("cross-session access or ticket replay")
	}
	var consumed atomic.Int32
	var threads sync.WaitGroup
	for range 8 {
		threads.Go(func() {
			if b.take(owner, now) == ready {
				consumed.Add(1)
			}
		})
	}
	threads.Wait()
	if consumed.Load() != 1 {
		t.Fatal("staged provider material must have exactly one consumer")
	}
	replacement, ok := b.begin(other, now)
	if !ok || replacement == ticket || b.stage(ticket, ready, now) || !b.stage(replacement, ready, now) {
		t.Fatal("replacement selection was not independent of the old one")
	}
	next, ok := b.begin(owner, now.Add(2*time.Minute))
	if !ok || b.take(other, now.Add(2*time.Minute)) != nil {
		t.Fatal("an expired handoff retained the slot or returned material")
	}
	b.retire(owner)
	if b.stage(next, ready, now.Add(3*time.Minute)) {
		t.Fatal("logout left the pending handoff active")
	}
}

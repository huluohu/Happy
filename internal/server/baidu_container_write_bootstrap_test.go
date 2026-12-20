package server

import (
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

func TestOwnedBaiduWriteBootstrapRequiresSeparateOwnerChoice(t *testing.T) {
	now := time.Unix(800, 0)
	const owner, foreign = "owning-fixture", "replacement-fixture"
	p, err := cloudstorage.NewBaiduDirectoryBrowser("owned-app", "owned-secret", "http://127.0.0.1:8902/baidu/oauth", "/owned")
	if err != nil {
		t.Fatal(err)
	}
	b := new(baiduContainerBootstrap)
	var closed atomic.Int32
	closer := func() { closed.Add(1) }
	// The local transport API holds ownership until Stage accepts.
	read, ok := b.begin(owner, now)
	if !ok || b.stageAccess(read, baiduContainerSync, p, closer, now) {
		t.Fatal("read-only ticket was used for a write transport")
	}
	b.retire(owner)
	sync, ok := b.beginAccess(owner, baiduContainerSync, now)
	if !ok || b.stage(sync, p, now) || b.stageAccess(sync, baiduContainerSync, p, nil, now) ||
		!b.stageAccess(sync, baiduContainerSync, p, closer, now) {
		t.Fatal("write admission accepted wrong mode, missed custody, or did not stage")
	}
	b.retire(foreign)
	if b.take(foreign, now) != nil || b.take(owner, now) != nil || closed.Load() != 0 {
		t.Fatal("read confirmation or unrelated owner interfered with write setup")
	}
	if got := b.takeAccess(foreign, baiduContainerSync, now); got != nil {
		t.Fatal("foreign session consumed write setup")
	}
	got := b.takeAccess(owner, baiduContainerSync, now)
	if got == nil || got.provider != p || got.access != baiduContainerSync || got.retire == nil ||
		b.takeAccess(owner, baiduContainerSync, now) != nil {
		t.Fatal("write confirmation failed to transfer exact custody once")
	}
	got.retire()
	if closed.Load() != 1 {
		t.Fatal("transferred custody was not retired")
	}
	sync, ok = b.beginAccess(owner, baiduContainerSync, now)
	if !ok || !b.stageAccess(sync, baiduContainerSync, p, closer, now) {
		t.Fatal("second choice not staged")
	}
	if got := b.takeAccess(owner, baiduContainerSync, now.Add(2*time.Minute)); got != nil || closed.Load() != 2 {
		t.Fatal("expired setup retained the host transport")
	}
	sync, ok = b.beginAccess(owner, baiduContainerSync, now)
	if !ok || !b.stageAccess(sync, baiduContainerSync, p, closer, now) {
		t.Fatal("last choice not staged")
	}
	b.retire(owner)
	b.retire(owner)
	if closed.Load() != 3 {
		t.Fatal("logout did not retire exactly one owned transport")
	}
}

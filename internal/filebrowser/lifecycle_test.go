package filebrowser_test

import (
	"context"
	"errors"
	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
	"testing"
)

func TestFileAuthorityStoreFenceGeneration(t *testing.T) {
	s, f, a := opened(t)
	ctx, cancel := context.WithCancel(context.Background())
	blockedAtRegister, closedAtRegister, unwatch := s.WatchAuthority(cancel)
	if blockedAtRegister || closedAtRegister {
		t.Fatal("initial observer state")
	}
	defer unwatch()
	if blocked, closed := s.AuthorityState(); blocked || closed {
		t.Fatal("fresh store unavailable")
	}
	f.FailOnce(ft.PointIndexWrite, errors.New("synthetic metadata fault"))
	if _, e := s.Reserve(a, "fault.txt", 1); fb.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatal(e)
	}
	select {
	case <-ctx.Done():
	default:
		t.Fatal("module fence not synchronous")
	}
	if blocked, closed := s.AuthorityState(); !blocked || closed {
		t.Fatal("wrong fenced state")
	}
	fresh, freshCancel := context.WithCancel(context.Background())
	defer freshCancel()
	blockedAtRegister, closedAtRegister, remove := s.WatchAuthority(freshCancel)
	if !blockedAtRegister || closedAtRegister {
		t.Fatal("recovery observer state")
	}
	defer remove()
	if _, e := s.List(a); e != nil {
		t.Fatal("blocked recovery unreadable", e)
	}
	if _, e := s.Reserve(a, "no-write.txt", 1); e == nil {
		t.Fatal("fenced mutation accepted")
	}
	select {
	case <-fresh.Done():
		t.Fatal("fresh recovery grant cancelled by existing fence")
	default:
	}
	removed, removedCancel := context.WithCancel(context.Background())
	_, _, stop := s.WatchAuthority(removedCancel)
	stop()
	stop()
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case <-fresh.Done():
	default:
		t.Fatal("close did not cancel recovery generation")
	}
	select {
	case <-removed.Done():
		t.Fatal("removed observer called")
	default:
	}
	removedCancel()
	after, afterCancel := context.WithCancel(context.Background())
	defer afterCancel()
	blockedAtRegister, closedAtRegister, stop = s.WatchAuthority(afterCancel)
	stop()
	if !blockedAtRegister || !closedAtRegister {
		t.Fatal("closed observer state")
	}
	select {
	case <-after.Done():
	default:
		t.Fatal("closed store accepted authority")
	}
}

func TestFileAuthorityRegistrationBeforePendingFence(t *testing.T) {
	s, f, a := opened(t)
	barrier := f.Pause(ft.PointIndexWrite)
	f.FailOnce(ft.PointIndexWrite, errors.New("synthetic pending fence"))
	t.Cleanup(barrier.Release)
	done := make(chan error, 1)
	go func() { _, e := s.Reserve(a, "pending.txt", 1); done <- e }()
	<-barrier.Reached
	ctx, cancel := context.WithCancel(context.Background())
	blocked, closed, remove := s.WatchAuthority(cancel)
	defer remove()
	if blocked || closed {
		t.Fatal("pending metadata falsely fenced")
	}
	barrier.Release()
	if e := <-done; fb.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatal(e)
	}
	select {
	case <-ctx.Done():
	default:
		t.Fatal("registration before fence lost notification")
	}
	fresh, freshCancel := context.WithCancel(context.Background())
	defer freshCancel()
	blocked, closed, stop := s.WatchAuthority(freshCancel)
	defer stop()
	if !blocked || closed {
		t.Fatal("post-fence registration observation inconsistent")
	}
	select {
	case <-fresh.Done():
		t.Fatal("post-fence read grant incorrectly cancelled")
	default:
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case <-fresh.Done():
	default:
		t.Fatal("close lost post-fence registration")
	}
}

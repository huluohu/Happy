package filebrowsertest_test

import (
	"errors"
	"sync"
	"testing"

	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestFakeCheckpointPauseThenFailure(t *testing.T) {
	s := ft.NewStorage(image("old"), nil)
	b := s.Pause(ft.PointLoad)
	injected := errors.New("load")
	s.FailOnce(ft.PointLoad, injected)
	done := make(chan error, 1)
	go func() { _, e := s.Load(); done <- e }()
	requireReached(t, b)
	select {
	case <-done:
		t.Fatal("pause did not block before failure")
	default:
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); b.Release() }()
	}
	wg.Wait()
	if e := <-done; !errors.Is(e, injected) {
		t.Fatal(e)
	}
	if _, e := s.Load(); e != nil {
		t.Fatal("checkpoint retained failure or barrier", e)
	}
}

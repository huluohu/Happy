//go:build linux && amd64

package localai

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIndependentPrivateFormattingAndSeals(t *testing.T) {
	private := Result{Text: "INDEPENDENT_PRIVATE_SENTINEL", Finish: "unspecified", ModelID: modelID}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, value := range []any{private, &private} {
			if s := fmt.Sprintf(format, value); strings.Contains(s, private.Text) {
				t.Fatalf("format leaked private result through %s", format)
			}
		}
	}
	r := fixtureRunner(t)
	for _, a := range []*asset{r.engine, r.model} {
		seals, e := unix.FcntlInt(a.sealed.Fd(), unix.F_GET_SEALS, 0)
		required := unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
		if e != nil || seals&required != required {
			t.Fatal("incomplete immutable snapshot")
		}
	}
}
func TestIndependentSourceReplacementRefusesBeforeInvocation(t *testing.T) {
	r := fixtureRunner(t)
	path := r.model.path
	old := path + "-preserved"
	if e := os.Rename(path, old); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(old)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	result, e := r.Ask(context.Background(), "PRIVATE_SENTINEL")
	if !errors.Is(e, ErrUnavailable) || result.Text != "" {
		t.Fatal("new inode inherited old verification", e)
	}
}
func TestIndependentConcurrentCloseCancelsAndJoins(t *testing.T) {
	r := fixtureRunner(t)
	ask := make(chan error, 1)
	go func() {
		result, e := r.Ask(context.Background(), "fixture_wait")
		if result.Text != "" {
			ask <- errors.New("partial")
		} else {
			ask <- e
		}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		busy := r.busy
		r.mu.Unlock()
		if busy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not admitted")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- r.Close(ctx) }()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal("close failed", e)
		}
	}
	select {
	case <-r.done:
	default:
		t.Fatal("Close returned before owned cleanup")
	}
	select {
	case e := <-ask:
		if !errors.Is(e, ErrCancelled) {
			t.Fatal("request not cancelled", e)
		}
	case <-time.After(time.Second):
		t.Fatal("Ask caller did not receive cancellation after joined cleanup")
	}
}

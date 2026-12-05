package localai

import (
	"context"
	"errors"
	"testing"
)

func TestUnopenedRunnerFailsClosedWithoutPanic(t *testing.T) {
	for _, name := range []string{"nil-ask", "zero-ask", "nil-close", "zero-close"} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() != nil {
					t.Fatal("unopened native handle panicked")
				}
			}()
			var r *Runner
			if name == "zero-ask" || name == "zero-close" {
				r = &Runner{}
			}
			var e error
			if name == "nil-ask" || name == "zero-ask" {
				v, err := r.Ask(context.Background(), "hello")
				e = err
				if v.Text != "" {
					t.Fatal("invalid handle returned output")
				}
			} else {
				e = r.Close(context.Background())
			}
			if !errors.Is(e, ErrUnavailable) {
				t.Fatal("unopened handle not rejected", e)
			}
		})
	}
}

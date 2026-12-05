//go:build linux && amd64

package localai

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestBoundedOutputRejectsOverflow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &boundedOutput{cancel: cancel}
	w.Write(bytes.Repeat([]byte{'a'}, 16385))
	if !w.exceeded || ctx.Err() == nil || w.buf.Len() > 16384 {
		t.Fatal("overflow not bounded and cancelled")
	}
}
func TestResultRejectsUnsafeOutput(t *testing.T) {
	for _, b := range [][]byte{nil, {0xff}, []byte(" \n")} {
		if _, e := validatedResult(b); !errors.Is(e, ErrInference) {
			t.Fatal("unsafe output admitted")
		}
	}
	r, e := validatedResult([]byte("plain generated text"))
	if e != nil || r.Finish != "unspecified" {
		t.Fatal("bounded result")
	}
}

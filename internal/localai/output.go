package localai

import (
	"bytes"
	"context"
)

type boundedOutput struct {
	buf      bytes.Buffer
	cancel   context.CancelFunc
	exceeded bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := 16384 - w.buf.Len()
	if n > remaining {
		w.exceeded = true
		w.cancel()
		p = p[:remaining]
	}
	w.buf.Write(p)
	return n, nil
}

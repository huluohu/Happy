package core

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"testing"
)

type textFlushErrorWriter struct {
	header            http.Header
	statuses, flushes int
	err               error
}

func (w *textFlushErrorWriter) Header() http.Header                          { return w.header }
func (w *textFlushErrorWriter) WriteHeader(int)                              { w.statuses++ }
func (w *textFlushErrorWriter) Write(p []byte) (int, error)                  { return len(p), nil }
func (w *textFlushErrorWriter) FlushError() error                            { w.flushes++; return w.err }
func (w *textFlushErrorWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) { return nil, nil, w.err }

func TestAccessResponseFlushError(t *testing.T) {
	sentinel := errors.New("synthetic final flush")
	for _, outer := range []bool{false, true} {
		base := &textFlushErrorWriter{header: make(http.Header), err: sentinel}
		var underlying http.ResponseWriter = base
		if outer {
			underlying = businessAuthWriter{underlying}
		}
		access := &accessResponse{ResponseWriter: underlying}
		var selected http.ResponseWriter = staticNoStoreWriter{businessAuthWriter{access}}
		if got := http.NewResponseController(selected).Flush(); got != sentinel {
			t.Fatal("flush error was hidden", got)
		}
		if access.status != 200 || base.statuses != 1 || base.flushes != 1 {
			t.Fatal("implicit status accounting", access.status, base.statuses, base.flushes)
		}
		var legacy http.Flusher = access
		legacy.Flush()
		if base.statuses != 1 || base.flushes != 2 {
			t.Fatal("legacy flush changed accounting")
		}
		if access.Unwrap() != underlying {
			t.Fatal("unwrap changed")
		}
		if _, _, err := http.NewResponseController(selected).Hijack(); err != sentinel {
			t.Fatal("hijack error hidden")
		}
	}
}

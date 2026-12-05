package server

import (
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

type folderDeadlineResponse struct {
	http.ResponseWriter
	deadlines       []time.Time
	short           bool
	writes, flushes int
}

func (r *folderDeadlineResponse) SetWriteDeadline(d time.Time) error {
	r.deadlines = append(r.deadlines, d)
	return nil
}
func (r *folderDeadlineResponse) Write(p []byte) (int, error) {
	r.writes++
	if r.short {
		return len(p) - 1, nil
	}
	return len(p), nil
}
func (r *folderDeadlineResponse) FlushError() error {
	r.flushes++
	return nil
}

func TestFolderBinaryWriterBoundsFlushAndDoesNotReopenAfterClose(t *testing.T) {
	wire := new(folderDeadlineResponse)
	bound := time.Now().Add(time.Second)
	w := &folderDownloadWriter{w: wire, rc: http.NewResponseController(wire), bound: bound}
	if n, e := w.Write([]byte("abc")); n != 3 || e != nil || wire.flushes != 1 {
		t.Fatalf("normal write %d %v; flushes %d", n, e, wire.flushes)
	}
	if len(wire.deadlines) != 1 || !wire.deadlines[0].Equal(bound) {
		t.Fatalf("not bounded by the absolute transfer deadline: %v", wire.deadlines)
	}
	wire.short = true
	if n, e := w.Write([]byte("xyz")); n != 2 || !errors.Is(e, io.ErrShortWrite) || wire.flushes != 1 {
		t.Fatalf("short write %d %v; flushes %d", n, e, wire.flushes)
	}
	if e := w.Close(); e != nil || len(wire.deadlines) != 3 || wire.deadlines[2].After(time.Now()) {
		t.Fatalf("close did not interrupt the deadline: %v, %v", wire.deadlines, e)
	}
	if n, e := w.Write([]byte("never")); n != 0 || !errors.Is(e, io.ErrClosedPipe) ||
		wire.writes != 2 || len(wire.deadlines) != 3 {
		t.Fatalf("closed writer was rearmed: %d %v, %v", n, e, wire.deadlines)
	}
}

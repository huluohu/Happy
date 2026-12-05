package filebrowser

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// This test isolates the real fileHTTPWriter. A synthetic ResponseWriter can
// violate Writer's full-or-error contract even though net/http normally does not.
type outputContractWriter struct {
	*httptest.ResponseRecorder
	n                            int
	err, flushErr                error
	flushes, readSets, writeSets int
	requested                    int
}

func (w *outputContractWriter) Write(p []byte) (int, error) {
	w.requested = len(p)
	return w.n, w.err
}
func (w *outputContractWriter) FlushError() error {
	w.flushes++
	return w.flushErr
}
func (w *outputContractWriter) SetReadDeadline(time.Time) error  { w.readSets++; return nil }
func (w *outputContractWriter) SetWriteDeadline(time.Time) error { w.writeSets++; return nil }

// Only Check is used by fileHTTPWriter.Write; all other authority operations
// belong to the existing handler/Store fixtures, not this isolated contract test.
type outputWriterAccess struct{ Access }

func (outputWriterAccess) Check() error { return nil }

func TestHTTPDownloadWriterOutputContract(t *testing.T) {
	for _, tc := range []struct {
		name          string
		requested, n  int
		err, flushErr error
		wantFlushes   int
		wantProgress  bool
	}{
		{"short_nil", 1024, 37, nil, nil, 0, false},
		{"zero_nil", 1024, 0, nil, nil, 0, false},
		{"negative_nil", 1024, -1, nil, nil, 0, false},
		{"oversized_nil", 1024, 1025, nil, nil, 0, false},
		{"short_error", 1024, 37, io.ErrClosedPipe, nil, 0, false},
		{"zero_error", 1024, 0, io.ErrClosedPipe, nil, 0, false},
		{"negative_error", 1024, -1, io.ErrClosedPipe, nil, 0, false},
		{"oversized_error", 1024, 1025, io.ErrClosedPipe, nil, 0, false},
		{"full_error", 1024, 1024, io.ErrClosedPipe, nil, 0, false},
		{"failed_flush", 1024, 1024, nil, io.ErrClosedPipe, 1, false},
		{"full_success", 1024, 1024, nil, nil, 1, true},
		{"tail_success", 113, 113, nil, nil, 1, true},
		{"empty_success", 0, 0, nil, nil, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := &outputContractWriter{ResponseRecorder: httptest.NewRecorder(), n: tc.n, err: tc.err, flushErr: tc.flushErr}
			timer := time.NewTimer(time.Hour)
			defer timer.Stop()
			scope := &fileScope{ctx: context.Background(), bound: time.Now().Add(TransferTimeout), rc: http.NewResponseController(dst), timer: timer}
			w := &fileHTTPWriter{scope: scope, access: outputWriterAccess{}, writer: dst}
			n, err := w.Write(make([]byte, tc.requested))
			if n != tc.n || dst.requested != tc.requested {
				t.Errorf("count/request changed: n=%d want=%d requested=%d want=%d", n, tc.n, dst.requested, tc.requested)
			}
			switch {
			case tc.err != nil:
				if err != tc.err {
					t.Errorf("write error=%v want original %v", err, tc.err)
				}
			case tc.flushErr != nil:
				if err != tc.flushErr {
					t.Errorf("flush error=%v want original %v", err, tc.flushErr)
				}
			case tc.n != tc.requested:
				if !errors.Is(err, io.ErrShortWrite) {
					t.Errorf("invalid/short nil result error=%v want ErrShortWrite", err)
				}
			default:
				if err != nil {
					t.Errorf("successful output error=%v", err)
				}
			}
			wantSets := 0
			if tc.wantProgress {
				wantSets = 1
			}
			if dst.flushes != tc.wantFlushes || dst.readSets != wantSets || dst.writeSets != wantSets {
				t.Errorf("flushes=%d want=%d read_deadlines=%d write_deadlines=%d want_each=%d", dst.flushes, tc.wantFlushes, dst.readSets, dst.writeSets, wantSets)
			}
		})
	}
}

package filebrowser_test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

type completedOutputEvent struct {
	kind     string
	at       time.Time
	deadline time.Time
	n, want  int
	err      error
}

// Collection does no I/O in the handler and is safe for deadline callbacks.
type completedOutputLog struct {
	mu     sync.Mutex
	events []completedOutputEvent
}

func (l *completedOutputLog) add(e completedOutputEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.at = time.Now()
	l.events = append(l.events, e)
}

func (l *completedOutputLog) snapshot() []completedOutputEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]completedOutputEvent(nil), l.events...)
}

// Pacing precedes the original application Write. It neither divides writes
// nor changes socket buffers or deadlines. Each capability delegates once to
// the real ResponseWriter, and pending output completes only after Flush.
// Write/Flush run on the handler goroutine; only log.add is shared with the
// file scope's deadline callbacks. This helper starts no goroutines or timers.
type completedOutputWriter struct {
	http.ResponseWriter
	log     *completedOutputLog
	pace    time.Duration
	pending int
}

func (w *completedOutputWriter) Write(p []byte) (int, error) {
	w.pending = 0
	w.log.add(completedOutputEvent{kind: "write_enter", want: len(p)})
	time.Sleep(w.pace)
	n, err := w.ResponseWriter.Write(p)
	w.log.add(completedOutputEvent{kind: "write_return", n: n, want: len(p), err: err})
	if err == nil && n == len(p) && n > 0 {
		w.pending = n
	}
	return n, err
}

func (w *completedOutputWriter) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	w.log.add(completedOutputEvent{kind: "flush_return", err: err})
	if err == nil && w.pending > 0 {
		w.log.add(completedOutputEvent{kind: "completed_output", n: w.pending})
	}
	w.pending = 0
	return err
}

func (w *completedOutputWriter) SetReadDeadline(d time.Time) error {
	err := http.NewResponseController(w.ResponseWriter).SetReadDeadline(d)
	w.log.add(completedOutputEvent{kind: "read_deadline", deadline: d, err: err})
	return err
}

func (w *completedOutputWriter) SetWriteDeadline(d time.Time) error {
	err := http.NewResponseController(w.ResponseWriter).SetWriteDeadline(d)
	w.log.add(completedOutputEvent{kind: "write_deadline", deadline: d, err: err})
	return err
}

// This double qualifies only the observational helper, not HTTP delivery.
// The separate socket test below uses the actual net/http ResponseWriter.
type completedOutputProbe struct {
	*httptest.ResponseRecorder
	write         func([]byte) (int, error)
	flush         func() error
	readDeadline  func(time.Time) error
	writeDeadline func(time.Time) error
}

func (w *completedOutputProbe) Write(p []byte) (int, error) { return w.write(p) }
func (w *completedOutputProbe) FlushError() error           { return w.flush() }
func (w *completedOutputProbe) SetReadDeadline(d time.Time) error {
	return w.readDeadline(d)
}
func (w *completedOutputProbe) SetWriteDeadline(d time.Time) error {
	return w.writeDeadline(d)
}

// A wrapper that fabricates success, drops a partial count/error, or reports
// completion before real Flush returns must fail before any socket run.
func TestHTTPCompletedOutputWrapperContract(t *testing.T) {
	writeErr := errors.New("underlying write failed")
	flushErr := errors.New("underlying flush failed")
	for _, tc := range []struct {
		name               string
		n                  int
		writeErr, flushErr error
		wantComplete       int
	}{
		{"full_write_and_flush", 4, nil, nil, 1},
		{"short_write", 2, nil, nil, 0},
		{"partial_write_error", 2, writeErr, nil, 0},
		{"full_write_error", 4, writeErr, nil, 0},
		{"flush_error", 4, nil, flushErr, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &completedOutputLog{}
			checkNoCompletion := func() {
				for _, e := range log.snapshot() {
					if e.kind == "completed_output" {
						t.Error("reported success before underlying Write and Flush returned")
					}
				}
			}
			writes, flushes := 0, 0
			underlying := &completedOutputProbe{ResponseRecorder: httptest.NewRecorder()}
			underlying.write = func(p []byte) (int, error) {
				writes++
				if !bytes.Equal(p, []byte{0, 255, 1, 2}) {
					t.Errorf("changed delegated bytes: %v", p)
				}
				checkNoCompletion()
				return tc.n, tc.writeErr
			}
			underlying.flush = func() error {
				flushes++
				checkNoCompletion()
				return tc.flushErr
			}
			w := &completedOutputWriter{ResponseWriter: underlying, log: log}
			n, err := w.Write([]byte{0, 255, 1, 2})
			if n != tc.n || err != tc.writeErr || writes != 1 {
				t.Fatalf("Write result/calls: n=%d err=%v calls=%d", n, err, writes)
			}
			checkNoCompletion()
			if err = w.FlushError(); err != tc.flushErr || flushes != 1 {
				t.Fatalf("Flush result/calls: err=%v calls=%d", err, flushes)
			}
			completed := 0
			for _, e := range log.snapshot() {
				if e.kind == "completed_output" {
					completed++
					if e.n != 4 {
						t.Errorf("completed bytes=%d, want 4", e.n)
					}
				}
			}
			if completed != tc.wantComplete {
				t.Errorf("completed outputs=%d, want %d", completed, tc.wantComplete)
			}
			// An additional final-tail Flush cannot invent another completion.
			underlying.flush = func() error { flushes++; return nil }
			if err = w.FlushError(); err != nil || flushes != 2 {
				t.Fatalf("final Flush result/calls: err=%v calls=%d", err, flushes)
			}
			for _, e := range log.snapshot() {
				if e.kind == "completed_output" {
					completed--
				}
			}
			if completed != 0 {
				t.Error("final-tail Flush fabricated an output completion")
			}
		})
	}
	t.Run("deadline_results", func(t *testing.T) {
		deadlineErr := errors.New("underlying deadline failed")
		readAt, writeAt := time.Now().Add(time.Minute), time.Now().Add(2*time.Minute)
		reads, writes := 0, 0
		underlying := &completedOutputProbe{ResponseRecorder: httptest.NewRecorder()}
		underlying.readDeadline = func(d time.Time) error {
			reads++
			if d != readAt {
				t.Error("read deadline changed")
			}
			return deadlineErr
		}
		underlying.writeDeadline = func(d time.Time) error {
			writes++
			if d != writeAt {
				t.Error("write deadline changed")
			}
			return deadlineErr
		}
		w := &completedOutputWriter{ResponseWriter: underlying, log: &completedOutputLog{}}
		rc := http.NewResponseController(w)
		if err := rc.SetReadDeadline(readAt); err != deadlineErr || reads != 1 {
			t.Fatalf("read deadline result/calls: err=%v calls=%d", err, reads)
		}
		if err := rc.SetWriteDeadline(writeAt); err != deadlineErr || writes != 1 {
			t.Fatalf("write deadline result/calls: err=%v calls=%d", err, writes)
		}
	})
}

// Removing either subsequent socket write-deadline renewal or Download.WriteTo
// Store progress renewal must interrupt this fixture. Both independent owners
// are needed to complete output beyond the management server's 15-second bound.
// This is NOT the tiny-window peer-read fixture in http_test.go: peer reads or
// TCP ACKs inside an outstanding Write are not observable completed progress.
func TestHTTPCompletedOutputRenewsActualDeadlines(t *testing.T) {
	s, storage, a := opened(t)
	payload := bytes.Repeat([]byte{0, 255, 1, 2}, 5*32768/4)
	receipt := publish(t, s, a, "completed-output.dat", payload, key(1))
	ts := httptest.NewUnstartedServer(nil)
	origin := "http://" + ts.Listener.Addr().String()
	h, err := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, origin, func(*http.Request) (fb.Access, error) {
		return access("owner", "epoch", "session"), nil
	})
	if err != nil {
		ts.Close()
		t.Fatal(err)
	}
	log := &completedOutputLog{}
	handlerDone := make(chan struct{})
	normalReturn := false
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(completedOutputEvent{kind: "handler_enter"})
		defer func() {
			log.add(completedOutputEvent{kind: "handler_exit"})
			close(handlerDone)
		}()
		h.ServeHTTP(&completedOutputWriter{ResponseWriter: w, log: log, pace: 4 * time.Second}, r)
		normalReturn = true
	})
	ts.Config.ReadTimeout = 10 * time.Second
	ts.Config.WriteTimeout = 15 * time.Second
	ts.Config.ReadHeaderTimeout = 5 * time.Second
	ts.Config.MaxHeaderBytes = 16 << 10
	ts.Start()
	t.Cleanup(ts.Close)
	started := time.Now()
	c, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err = c.SetDeadline(started.Add(28 * time.Second)); err != nil {
		t.Fatal(err)
	}
	body := httpJSON(fb.DownloadRequest{FileID: receipt.FileID, Revision: 1, SHA256: receipt.After.SHA256})
	_, err = fmt.Fprintf(c, "POST /api/files/download HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", ts.Listener.Addr(), ts.URL, len(body), body)
	if err != nil {
		t.Fatal(err)
	}
	res, readErr := http.ReadResponse(bufio.NewReader(c), nil)
	status := 0
	got := make([]byte, 0, len(payload))
	failedReadN := 0
	if readErr == nil {
		status = res.StatusCode
		defer res.Body.Close()
		for len(got) < len(payload) {
			var block [32768]byte
			n, err := io.ReadFull(res.Body, block[:])
			got = append(got, block[:n]...)
			log.add(completedOutputEvent{kind: "client_read", n: n, want: len(block), err: err})
			if err != nil {
				failedReadN, readErr = n, err
				break
			}
		}
		if readErr == nil {
			var tail [1]byte
			n, err := res.Body.Read(tail[:])
			log.add(completedOutputEvent{kind: "client_final_read", n: n, err: err})
			readErr = err
			if n != 0 {
				got = append(got, tail[:n]...)
			}
		}
	}
	// EOF can arrive before the final Flush and descriptor cleanup. Join the
	// actual handler, including its deferred cleanup, before inspecting readers.
	joinTimer := time.NewTimer(time.Until(started.Add(35 * time.Second)))
	defer joinTimer.Stop()
	select {
	case <-handlerDone:
	case <-joinTimer.C:
		_ = c.Close()
		t.Fatal("handler did not exit within the bounded fixture")
	}
	readersAtExit := storage.OpenReaders()
	_ = c.Close()
	ts.Close()            // Joins the owned HTTP server's connection goroutines.
	closeErr := s.Close() // Joins Store workers; Download.Close joined its watcher.
	events := log.snapshot()
	if len(events) == 0 || events[0].kind != "handler_enter" {
		t.Fatal("missing handler entry observation")
	}
	entry, lastComplete := events[0].at, events[0].at
	completed, writes := 0, 0
	exited := false
	for _, e := range events {
		deadlineAfterEntry := time.Duration(0)
		if !e.deadline.IsZero() {
			deadlineAfterEntry = e.deadline.Sub(entry)
		}
		t.Logf("event=%s at=%s n=%d want=%d deadline=%s err=%v", e.kind, e.at.Sub(entry), e.n, e.want, deadlineAfterEntry, e.err)
		if exited && e.kind != "client_read" && e.kind != "client_final_read" {
			t.Errorf("late callback after handler exit: %s", e.kind)
		}
		switch e.kind {
		case "handler_exit":
			exited = true
		case "write_enter":
			writes++
			if e.want != 32768 {
				t.Errorf("destination Write size=%d, want 32768", e.want)
			}
		case "completed_output":
			completed++
			gap := e.at.Sub(lastComplete)
			t.Logf("completed_output=%d bytes=%d since_entry=%s gap=%s", completed, e.n, e.at.Sub(entry), gap)
			if e.n != 32768 || gap >= 10*time.Second {
				t.Errorf("completed output bytes=%d gap=%s", e.n, gap)
			}
			lastComplete = e.at
		}
	}
	t.Logf("client_bytes=%d failed_read_n=%d terminal_error=%v status=%d normal_handler_return=%t readers_at_handler_exit=%d readers_after_close=%d store_close_error=%v", len(got), failedReadN, readErr, status, normalReturn, readersAtExit, storage.OpenReaders(), closeErr)
	if status != 200 || readErr != io.EOF || !bytes.Equal(got, payload) {
		t.Errorf("completed-output contract interrupted: status=%d client_bytes=%d failed_read_n=%d err=%v exact_payload=%t", status, len(got), failedReadN, readErr, bytes.Equal(got, payload))
	}
	if writes != 5 || completed != 5 || lastComplete.Sub(entry) <= 15*time.Second {
		t.Errorf("completed-output evidence: writes=%d completions=%d last_completion=%s, want five full completions with the last beyond 15s", writes, completed, lastComplete.Sub(entry))
	}
	if !normalReturn || !exited || readersAtExit != 0 || storage.OpenReaders() != 0 || closeErr != nil {
		t.Errorf("cleanup: normal=%t exited=%t readers=%d/%d close=%v", normalReturn, exited, readersAtExit, storage.OpenReaders(), closeErr)
	}
}

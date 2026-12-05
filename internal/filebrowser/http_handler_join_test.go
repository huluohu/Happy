package filebrowser_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

// Content-Length EOF is not a handler-cleanup barrier. Reuse the caller's
// existing absolute deadline; do not extend any socket or transfer deadline.
func httpDownloadReadersAfterHandler(done <-chan struct{}, deadline time.Time, storage *ft.Storage) (int, error) {
	// An already-completed handler needs no waiting budget. Check it before
	// introducing an expired timer that could win a ready/ready select.
	select {
	case <-done:
		return storage.OpenReaders(), nil
	default:
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-done:
		return storage.OpenReaders(), nil
	case <-timer.C:
		return 0, fmt.Errorf("handler did not exit before existing request deadline")
	}
}

// Delegate actual Flush once, then hold its return. The client can receive the
// complete Content-Length while the real Download.WriteTo still owns its reader.
// Deadline capabilities unwrap to the real ResponseWriter without alteration.
type heldCompletionWriter struct {
	http.ResponseWriter
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
}

func (w *heldCompletionWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *heldCompletionWriter) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil {
		w.once.Do(func() { close(w.entered) })
		<-w.release
	}
	return err
}

func TestHTTPDownloadCleanupWaitsForHandlerAfterClientEOF(t *testing.T) {
	s, storage, a := opened(t)
	payload := []byte{0, 255, 1, 2}
	receipt := publish(t, s, a, "joined.dat", payload, key(1))
	ts := httptest.NewUnstartedServer(nil)
	origin := "http://" + ts.Listener.Addr().String()
	h, err := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, origin, func(*http.Request) (fb.Access, error) { return access("owner", "epoch", "session"), nil })
	if err != nil {
		ts.Close()
		t.Fatal(err)
	}
	held, release, handlerDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		h.ServeHTTP(&heldCompletionWriter{ResponseWriter: w, entered: held, release: release}, r)
	})
	ts.Start()
	t.Cleanup(func() { unblock(); ts.Close() })
	c, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline := time.Now().Add(2 * time.Second)
	c.SetDeadline(deadline)
	body := httpJSON(fb.DownloadRequest{FileID: receipt.FileID, Revision: 1, SHA256: receipt.After.SHA256})
	if _, err = fmt.Fprintf(c, "POST /api/files/download HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", ts.Listener.Addr(), origin, len(body), body); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 200 || !bytes.Equal(got, payload) {
		t.Fatalf("actual complete body: %d %x %v", res.StatusCode, got, err)
	}
	select {
	case <-held:
	case <-time.After(time.Until(deadline)):
		t.Fatal("actual flush barrier not reached")
	}
	select {
	case <-handlerDone:
		t.Fatal("handler unexpectedly finished while completion held")
	default:
	}
	if n := storage.OpenReaders(); n != 1 {
		t.Fatalf("counterexample must hold a real reader after client EOF, got %d", n)
	}
	t.Log("actual client body EOF reached while handler is held and OpenReaders=1")
	type result struct {
		readers int
		err     error
	}
	checked := make(chan result, 1)
	go func() {
		n, e := httpDownloadReadersAfterHandler(handlerDone, deadline, storage)
		checked <- result{n, e}
	}()
	// A bounded held interval exposes the old premature read. Release is governed
	// by this test, not an assumed kernel-window size or production idle timeout.
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case got := <-checked:
		unblock()
		t.Fatalf("cleanup observation returned before handler completion: readers=%d err=%v", got.readers, got.err)
	case <-timer.C:
	}
	unblock()
	select {
	case got := <-checked:
		if got.err != nil || got.readers != 0 {
			t.Fatalf("joined cleanup: %+v", got)
		}
	case <-time.After(time.Until(deadline)):
		t.Fatal("cleanup join did not finish")
	}
	select {
	case <-handlerDone:
	default:
		t.Fatal("cleanup observation returned without handler completion")
	}
}

func TestHTTPDownloadCleanupAlreadyDoneWinsExpiredDeadline(t *testing.T) {
	store, storage, a := opened(t)
	receipt := publish(t, store, a, "held-reader.dat", []byte("data"), key(1))
	download, err := store.PrepareDownload(context.Background(), a, fb.DownloadRequest{FileID: receipt.FileID, Revision: 1, SHA256: receipt.After.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	defer download.Close()
	if storage.OpenReaders() != 1 {
		t.Fatal("fixture did not retain one real reader")
	}
	done := make(chan struct{})
	close(done)
	expired := time.Now().Add(-time.Second)
	failures := 0
	// Both select cases are ready in the unfixed helper. Repetition exposes the
	// choice without sleeps; completion is established before every invocation.
	for i := 0; i < 256; i++ {
		readers, err := httpDownloadReadersAfterHandler(done, expired, storage)
		if err != nil || readers != 1 {
			failures++
		}
	}
	if failures != 0 {
		t.Fatalf("completed handler misclassified with expired deadline in %d/256 calls", failures)
	}
}

func TestHTTPDownloadCleanupExpiredPendingDoesNotReadStorage(t *testing.T) {
	done := make(chan struct{})
	// A nil store panics if timeout incorrectly attempts a reader observation.
	if _, err := httpDownloadReadersAfterHandler(done, time.Now().Add(-time.Second), nil); err == nil {
		t.Fatal("pending handler accepted after its existing deadline")
	}
}

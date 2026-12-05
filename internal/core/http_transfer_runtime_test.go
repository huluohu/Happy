package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Dropping either business-server hook must fail before a profile can be used.
func TestHTTPTransferRuntimeOwnership(t *testing.T) {
	t.Run("shared business server", func(t *testing.T) {
		h, err := newSharedHTTPListener("127.0.0.1:0", make(chan struct{}, 8))
		if err != nil {
			t.Fatal(err)
		}
		defer h.listener.Close()
		assertHTTPTransferServerHooks(t, h.server)
	})
	t.Run("direct business server", func(t *testing.T) {
		f, err := newForward(Spec{Kind: "http", Listen: "127.0.0.1:0", Target: "127.0.0.1:1"}, make(chan struct{}, 8))
		if err != nil {
			t.Fatal(err)
		}
		defer f.close()
		assertHTTPTransferServerHooks(t, f.server)
	})
}

func assertHTTPTransferServerHooks(t *testing.T, s *http.Server) {
	t.Helper()
	if s.ConnContext == nil || s.ConnState == nil {
		t.Fatal("business server lacks HTTP transfer connection ownership hooks")
	}
	if s.ReadHeaderTimeout != 5*time.Second || s.ReadTimeout != 30*time.Second || s.WriteTimeout != 30*time.Second || s.IdleTimeout != 30*time.Second {
		t.Fatal("installing per-request ownership changed global deadlines")
	}
}

func transferPolicy() HTTPTransferPolicy {
	return HTTPTransferPolicy{Version: "bounded-v1", TotalSeconds: 5, UploadSeconds: 1, ResponseHeaderSeconds: 1}
}

type transferTestConn struct {
	net.Conn
	failRead, failWrite        bool
	closes                     atomic.Int32
	closeEntered, closeRelease chan struct{}
	closeOnce                  sync.Once
}

func (c *transferTestConn) SetReadDeadline(d time.Time) error {
	if c.failRead {
		return errors.New("synthetic read deadline failure")
	}
	return c.Conn.SetReadDeadline(d)
}
func (c *transferTestConn) SetWriteDeadline(d time.Time) error {
	if c.failWrite {
		return errors.New("synthetic write deadline failure")
	}
	return c.Conn.SetWriteDeadline(d)
}
func (c *transferTestConn) Close() error {
	c.closes.Add(1)
	c.closeOnce.Do(func() {
		if c.closeEntered != nil {
			close(c.closeEntered)
			<-c.closeRelease
		}
	})
	return c.Conn.Close()
}

type transferHarness struct {
	server *http.Server
	owner  *forward
	conn   *transferTestConn
	peer   net.Conn
	ctx    context.Context
	leases []*httpTransferLease
}

func newTransferHarness(t *testing.T) *transferHarness {
	t.Helper()
	a, b := net.Pipe()
	h := &transferHarness{server: &http.Server{}, owner: &forward{}, conn: &transferTestConn{Conn: a}, peer: b}
	configureHTTPTransferConnections(h.server)
	h.ctx = h.server.ConnContext(context.WithValue(context.Background(), http.ServerContextKey, h.server), h.conn)
	h.server.ConnState(h.conn, http.StateNew)
	h.server.ConnState(h.conn, http.StateActive)
	t.Cleanup(func() {
		h.server.ConnState(h.conn, http.StateClosed)
		h.conn.Conn.Close()
		h.peer.Close()
		h.owner.mu.Lock()
		defer h.owner.mu.Unlock()
		if len(h.owner.httpTransfers) != 0 {
			t.Errorf("forward leaked %d leases", len(h.owner.httpTransfers))
		}
		c := h.ctx.Value(httpTransferConnectionKey{}).(*httpTransferConnection)
		c.connections.mu.Lock()
		defer c.connections.mu.Unlock()
		if len(c.connections.connections) != 0 {
			t.Error("connection registry did not empty")
		}
		for _, l := range h.leases {
			if l.totalWatch != nil || l.uploadWatch != nil || l.requestWatch != nil {
				t.Error("lease retained timers/watchers")
			}
			select {
			case <-l.endDone:
			default:
				t.Error("lease ending barrier did not close")
			}
		}
	})
	return h
}
func (h *transferHarness) request(body io.ReadCloser) *http.Request {
	r := httptest.NewRequest("POST", "http://example.test/", nil).WithContext(h.ctx)
	r.Body = body
	return r
}
func (h *transferHarness) begin(t *testing.T, body io.ReadCloser) (*http.Request, *httpTransferLease) {
	t.Helper()
	r, l, err := beginHTTPTransfer(httptest.NewRecorder(), h.request(body), h.owner, transferPolicy())
	if err != nil {
		t.Fatal(err)
	}
	h.leases = append(h.leases, l)
	return r, l
}
func transferResult(t *testing.T, l *httpTransferLease, wantCode string, reusable bool) {
	t.Helper()
	select {
	case e, ok := <-l.Completion():
		if !ok || e.Lease != l || e.Code != wantCode || e.Reusable != reusable {
			t.Fatalf("completion = %+v, open=%v; want %q reusable=%v", e, ok, wantCode, reusable)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("completion missing")
	}
	if _, ok := <-l.Completion(); ok {
		t.Fatal("completion emitted twice")
	}
}
func noTransferResult(t *testing.T, l *httpTransferLease) {
	t.Helper()
	select {
	case e := <-l.Completion():
		t.Fatalf("premature completion: %+v", e)
	default:
	}
}

func TestHTTPTransferRuntimeOwnershipRejections(t *testing.T) {
	t.Run("missing connection owner", func(t *testing.T) {
		_, _, err := beginHTTPTransfer(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test", nil), &forward{}, transferPolicy())
		code(t, err, "http_transfer_unavailable")
	})
	for _, which := range []string{"missing forward", "HTTP2", "upgrade", "missing state hook", "read deadline", "write deadline", "closed forward", "invalid policy"} {
		t.Run(which, func(t *testing.T) {
			h := newTransferHarness(t)
			r := h.request(io.NopCloser(strings.NewReader("body")))
			f, p := h.owner, transferPolicy()
			savedState := h.server.ConnState
			switch which {
			case "missing forward":
				f = nil
			case "HTTP2":
				r.ProtoMajor = 2
			case "upgrade":
				r.Header.Set("Connection", "keep-alive, Upgrade")
			case "missing state hook":
				h.server.ConnState = nil
			case "read deadline":
				h.conn.failRead = true
			case "write deadline":
				h.conn.failWrite = true
			case "closed forward":
				f.closed = true
			case "invalid policy":
				p.TotalSeconds = 0
			}
			_, l, err := beginHTTPTransfer(httptest.NewRecorder(), r, f, p)
			if err == nil || l != nil {
				t.Fatalf("unsafe begin accepted: lease=%v err=%v", l, err)
			}
			if which == "missing state hook" {
				h.server.ConnState = savedState
			}
			if which == "read deadline" || which == "write deadline" {
				if h.conn.closes.Load() == 0 {
					t.Error("deadline failure left socket open")
				}
				h.owner.mu.Lock()
				n := len(h.owner.httpTransfers)
				h.owner.mu.Unlock()
				if n != 0 {
					t.Fatal("failed begin retained forward lease")
				}
			}
		})
	}
	t.Run("duplicate does not replace active lease", func(t *testing.T) {
		h := newTransferHarness(t)
		r, l := h.begin(t, http.NoBody)
		_, second, err := beginHTTPTransfer(httptest.NewRecorder(), h.request(http.NoBody), h.owner, transferPolicy())
		if err == nil || second != nil {
			t.Fatal("duplicate lease admitted")
		}
		if httpTransferLeaseFromContext(r.Context()) != l || h.conn.closes.Load() != 0 {
			t.Fatal("duplicate damaged first lease")
		}
		l.FinishHandler(true)
		h.server.ConnState(h.conn, http.StateIdle)
		transferResult(t, l, "", true)
	})
}

func TestHTTPTransferRuntimeOwnershipHookComposition(t *testing.T) {
	type marker struct{}
	contexts, states := 0, 0
	s := &http.Server{}
	s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		contexts++
		return context.WithValue(ctx, marker{}, "original")
	}
	s.ConnState = func(c net.Conn, state http.ConnState) { states++ }
	configureHTTPTransferConnections(s)
	configureHTTPTransferConnections(s)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx := s.ConnContext(context.WithValue(context.Background(), http.ServerContextKey, s), a)
	if contexts != 1 || ctx.Value(marker{}) != "original" {
		t.Fatal("original context hook lost or duplicated")
	}
	c := ctx.Value(httpTransferConnectionKey{}).(*httpTransferConnection)
	if c.conn != a {
		t.Fatal("socket was wrapped or replaced")
	}
	s.ConnState(a, http.StateActive)
	f := &forward{}
	_, l, err := beginHTTPTransfer(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test", nil).WithContext(ctx), f, transferPolicy())
	if err != nil {
		t.Fatal(err)
	}
	l.FinishHandler(true)
	s.ConnState(a, http.StateIdle)
	transferResult(t, l, "", true)
	s.ConnState(a, http.StateClosed)
	if states != 3 {
		t.Fatalf("original state hook called %d times", states)
	}
	if len(c.connections.connections) != 0 {
		t.Fatal("closed connection remains registered")
	}
}

func TestHTTPTransferBodyEOF(t *testing.T) {
	t.Run("no body is complete", func(t *testing.T) {
		for _, body := range []io.ReadCloser{nil, http.NoBody} {
			h := newTransferHarness(t)
			_, l := h.begin(t, body)
			if !l.UploadComplete() || l.uploadWatch != nil {
				t.Fatal("no body retained upload budget")
			}
			l.FinishHandler(true)
			h.server.ConnState(h.conn, http.StateIdle)
		}
	})
	t.Run("content length and close are not EOF", func(t *testing.T) {
		h := newTransferHarness(t)
		in := h.request(io.NopCloser(strings.NewReader("ab")))
		in.ContentLength = 2
		in.GetBody = func() (io.ReadCloser, error) {
			t.Error("replayed request body")
			return nil, errors.New("must not replay")
		}
		r, l, err := beginHTTPTransfer(httptest.NewRecorder(), in, h.owner, transferPolicy())
		if err != nil {
			t.Fatal(err)
		}
		h.leases = append(h.leases, l)
		if r.GetBody != nil {
			t.Fatal("body replay retained")
		}
		p := make([]byte, 2)
		if n, err := r.Body.Read(p); n != 2 || err != nil {
			t.Fatalf("read %d %v", n, err)
		}
		if l.UploadComplete() {
			t.Fatal("Content-Length was treated as EOF")
		}
		if err := r.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if l.UploadComplete() {
			t.Fatal("Close was treated as EOF")
		}
		l.FinishHandler(true)
		h.server.ConnState(h.conn, http.StateClosed)
		transferResult(t, l, "http_transfer_incomplete_upload", false)
	})
	t.Run("real EOF stops upload timer", func(t *testing.T) {
		h := newTransferHarness(t)
		r, l := h.begin(t, io.NopCloser(strings.NewReader("ab")))
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != "ab" {
			t.Fatalf("body = %q %v", got, err)
		}
		if !l.UploadComplete() {
			t.Fatal("real EOF not recorded")
		}
		select {
		case <-l.uploadWatch.done:
		default:
			t.Fatal("EOF did not drain upload callback")
		}
		l.FinishHandler(true)
		h.server.ConnState(h.conn, http.StateIdle)
	})
	t.Run("late EOF cannot outrun delayed timer", func(t *testing.T) {
		h := newTransferHarness(t)
		r, l := h.begin(t, io.NopCloser(strings.NewReader("")))
		// Delay scheduling of the timer, not time.Now or the monotonic deadline.
		l.uploadWatch.stopAndWait()
		time.Sleep(time.Until(l.uploadDeadline) + time.Millisecond)
		_, err := r.Body.Read(make([]byte, 1))
		if err == nil || l.UploadComplete() {
			t.Fatal("expired EOF accepted")
		}
		h.server.ConnState(h.conn, http.StateClosed)
		transferResult(t, l, "http_transfer_upload_timeout", false)
	})
	t.Run("upload timer cancels transport", func(t *testing.T) {
		h := newTransferHarness(t)
		// Install the fixture's finite read bound while both pipe ends are open.
		if err := h.peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		r, l := h.begin(t, io.NopCloser(strings.NewReader("unread")))
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("upload deadline did not cancel transport")
		}
		// Cancellation deliberately precedes Close; context.Done alone is not
		// a Close-completion barrier. Observe the actual peer EOF instead.
		if _, err := h.peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("upload timeout did not close downstream socket: %v", err)
		}
		if h.conn.closes.Load() == 0 {
			t.Fatal("upload timeout left downstream socket open")
		}
		h.server.ConnState(h.conn, http.StateClosed)
		transferResult(t, l, "http_transfer_upload_timeout", false)
	})
}

func TestHTTPTransferFinishingLease(t *testing.T) {
	t.Run("normal request cancellation is not lifetime cancellation", func(t *testing.T) {
		h := newTransferHarness(t)
		ctx, cancel := context.WithCancel(h.ctx)
		r, l, err := beginHTTPTransfer(deadlineForbiddenWriter{httptest.NewRecorder()}, h.request(http.NoBody).WithContext(ctx), h.owner, transferPolicy())
		if err != nil {
			t.Fatal(err)
		}
		h.leases = append(h.leases, l)
		l.FinishHandler(true)
		cancel()
		if r.Context().Err() == nil {
			t.Fatal("handler transport context not ended")
		}
		if h.conn.closes.Load() != 0 {
			t.Fatal("normal request cancel killed final flush")
		}
		if l.totalWatch == nil {
			t.Fatal("handler return stopped total budget")
		}
		noTransferResult(t, l)
		h.owner.abortHTTPTransfers("http_transfer_aborted")
		if h.conn.closes.Load() != 1 {
			t.Fatal("finishing lease escaped forward registry abort")
		}
		h.server.ConnState(h.conn, http.StateClosed)
		transferResult(t, l, "http_transfer_aborted", false)
	})
	t.Run("active request cancellation terminates", func(t *testing.T) {
		h := newTransferHarness(t)
		ctx, cancel := context.WithCancel(h.ctx)
		r, l, err := beginHTTPTransfer(httptest.NewRecorder(), h.request(http.NoBody).WithContext(ctx), h.owner, transferPolicy())
		if err != nil {
			t.Fatal(err)
		}
		h.leases = append(h.leases, l)
		cancel()
		<-r.Context().Done()
		// Finish must drain a cancellation callback already eligible to run.
		l.FinishHandler(true)
		if h.conn.closes.Load() == 0 {
			t.Fatal("active cancellation missed")
		}
		h.server.ConnState(h.conn, http.StateClosed)
		transferResult(t, l, "http_transfer_request_canceled", false)
	})
	t.Run("panic preserves propagation and aborts", func(t *testing.T) {
		h := newTransferHarness(t)
		_, l := h.begin(t, http.NoBody)
		func() {
			defer func() {
				if recover() != http.ErrAbortHandler {
					t.Fatal("abort panic changed")
				}
			}()
			completed := false
			defer func() { l.FinishHandler(completed) }()
			panic(http.ErrAbortHandler)
		}()
		if h.conn.closes.Load() != 1 {
			t.Fatal("panic left connection open")
		}
		h.server.ConnState(h.conn, http.StateClosed)
		transferResult(t, l, "http_transfer_aborted", false)
	})
	t.Run("total budget survives handler and net-http deadline reset", func(t *testing.T) {
		h := newTransferHarness(t)
		_, l := h.begin(t, http.NoBody)
		l.FinishHandler(true)
		// net/http clears socket deadlines in its body/background-read/finish paths.
		if err := h.conn.SetDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		noTransferResult(t, l)
		closed := make(chan error, 1)
		go func() { _, err := h.peer.Read(make([]byte, 1)); closed <- err }()
		select {
		case err := <-closed:
			if err == nil {
				t.Fatal("socket not closed")
			}
		case <-time.After(6 * time.Second):
			t.Fatal("total timeout lost after handler")
		}
		h.server.ConnState(h.conn, http.StateClosed)
		transferResult(t, l, "http_transfer_total_timeout", false)
	})
}

type deadlineForbiddenWriter struct{ http.ResponseWriter }

func (deadlineForbiddenWriter) SetReadDeadline(time.Time) error {
	panic("ResponseController read deadline used")
}
func (deadlineForbiddenWriter) SetWriteDeadline(time.Time) error {
	panic("ResponseController write deadline used")
}

func TestHTTPTransferCompletionEvidence(t *testing.T) {
	for _, which := range []string{"idle", "closed", "http_transfer_total_timeout", "http_transfer_upload_timeout", "http_transfer_aborted", "upstream_error", "downstream_write_error", "hijacked"} {
		t.Run(which, func(t *testing.T) {
			h := newTransferHarness(t)
			_, l := h.begin(t, http.NoBody)
			l.FinishHandler(true)
			noTransferResult(t, l)
			state := http.StateClosed
			want := which
			reusable := false
			switch which {
			case "idle":
				state = http.StateIdle
				want = ""
				reusable = true
			case "closed":
				want = "http_transfer_completion_unverified"
			case "hijacked":
				state = http.StateHijacked
				want = "http_transfer_aborted"
			default:
				l.Abort(which)
				l.Abort("later_reason")
			}
			h.server.ConnState(h.conn, state)
			h.server.ConnState(h.conn, http.StateClosed)
			h.server.ConnState(h.conn, http.StateClosed)
			l.Abort("late_old_callback")
			transferResult(t, l, want, reusable)
			if h.owner.httpStats.Responses != 0 || h.owner.httpStats.Failures != 0 {
				t.Fatal("runtime completion changed diagnostic counters")
			}
		})
	}
}

func TestHTTPTransferKeepAliveLeaseBarrier(t *testing.T) {
	t.Run("started timer drains before next lease", func(t *testing.T) {
		h := newTransferHarness(t)
		_, old := h.begin(t, http.NoBody)
		old.FinishHandler(true)
		old.totalWatch.stopAndWait()
		entered, release := make(chan struct{}), make(chan struct{})
		old.connection.mu.Lock()
		old.totalWatch = newHTTPTransferTimer(time.Now(), func() { close(entered); <-release; old.Abort("stale_total") })
		old.connection.mu.Unlock()
		<-entered
		idle := make(chan struct{})
		go func() { h.server.ConnState(h.conn, http.StateIdle); close(idle) }()
		awaitTransferEnding(t, old)
		next := make(chan *httpTransferLease, 1)
		errs := make(chan error, 1)
		go func() {
			h.server.ConnState(h.conn, http.StateActive)
			_, l, err := beginHTTPTransfer(httptest.NewRecorder(), h.request(http.NoBody), h.owner, transferPolicy())
			if err != nil {
				errs <- err
				return
			}
			next <- l
		}()
		select {
		case <-idle:
			t.Fatal("Idle crossed running callback")
		case <-next:
			t.Fatal("next lease crossed callback")
		case err := <-errs:
			t.Fatal(err)
		case <-time.After(20 * time.Millisecond):
		}
		released := time.Now()
		close(release)
		<-idle
		var current *httpTransferLease
		select {
		case current = <-next:
		case err := <-errs:
			t.Fatal(err)
		case <-time.After(time.Second):
			t.Fatal("next lease stuck")
		}
		h.leases = append(h.leases, current)
		if current.totalDeadline.Before(released.Add(5 * time.Second)) {
			t.Fatal("next request spent its budget waiting for previous lease cleanup")
		}
		old.Abort("stale_again")
		if h.conn.closes.Load() != 0 {
			t.Fatal("old callback closed next request")
		}
		transferResult(t, old, "", true)
		current.FinishHandler(true)
		h.server.ConnState(h.conn, http.StateIdle)
		transferResult(t, current, "", true)
	})
	t.Run("started socket close drains without holding forward lock", func(t *testing.T) {
		h := newTransferHarness(t)
		_, l := h.begin(t, http.NoBody)
		l.FinishHandler(true)
		h.conn.closeEntered = make(chan struct{})
		h.conn.closeRelease = make(chan struct{})
		aborted := make(chan struct{})
		go func() { h.owner.abortHTTPTransfers("http_transfer_aborted"); close(aborted) }()
		<-h.conn.closeEntered
		idle := make(chan struct{})
		go func() { h.server.ConnState(h.conn, http.StateIdle); close(idle) }()
		awaitTransferEnding(t, l)
		locked := make(chan struct{})
		go func() { h.owner.mu.Lock(); h.owner.mu.Unlock(); close(locked) }()
		select {
		case <-locked:
		case <-time.After(time.Second):
			t.Fatal("forward lock held during Close")
		}
		l.Abort("duplicate")
		closed := make(chan struct{})
		go func() { h.server.ConnState(h.conn, http.StateClosed); close(closed) }()
		select {
		case <-idle:
			t.Fatal("Idle ignored in-flight Close")
		case <-time.After(20 * time.Millisecond):
		}
		close(h.conn.closeRelease)
		for _, done := range []chan struct{}{aborted, idle, closed} {
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("duplicate cleanup deadlock")
			}
		}
		transferResult(t, l, "http_transfer_aborted", false)
	})
}
func awaitTransferEnding(t *testing.T, l *httpTransferLease) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		l.connection.mu.Lock()
		ending := l.ending
		l.connection.mu.Unlock()
		if ending {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("cleanup did not enter barrier")
}

func TestHTTPTransferRuntimeKeepAliveHTTPAndTLS(t *testing.T) {
	for _, tlsEnabled := range []bool{false, true} {
		t.Run(fmt.Sprint("tls=", tlsEnabled), func(t *testing.T) {
			f := &forward{}
			leases := make(chan *httpTransferLease, 2)
			peers := make(chan string, 2)
			failures := make(chan error, 4)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r, l, err := beginHTTPTransfer(w, r, f, transferPolicy())
				if err != nil {
					failures <- err
					http.Error(w, "lease", 500)
					return
				}
				completed := false
				defer func() { l.FinishHandler(completed) }()
				c := r.Context().Value(httpTransferConnectionKey{}).(*httpTransferConnection)
				_, isTLS := c.conn.(*tls.Conn)
				if isTLS != tlsEnabled || (r.TLS != nil) != tlsEnabled {
					failures <- errors.New("original TLS type/state lost")
				}
				io.Copy(io.Discard, r.Body)
				io.WriteString(w, "ok")
				peers <- r.RemoteAddr
				leases <- l
				completed = true
			})
			url, client := serveHTTPTransferTest(t, handler, tlsEnabled)
			defer client.CloseIdleConnections()
			for i := 0; i < 2; i++ {
				resp, err := client.Get(url)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || string(body) != "ok" {
					t.Fatalf("response %q %v", body, err)
				}
				transferResult(t, <-leases, "", true)
			}
			if a, b := <-peers, <-peers; a != b {
				t.Fatal("successful lease forced Connection: close")
			}
			select {
			case err := <-failures:
				t.Fatal(err)
			default:
			}
			f.mu.Lock()
			n := len(f.httpTransfers)
			f.mu.Unlock()
			if n != 0 {
				t.Fatal("real server leaked leases")
			}
		})
	}
}

// Use a real business-style server: httptest.Start itself replaces ConnState
// after configuration, which the production hook-integrity gate rightly rejects.
func serveHTTPTransferTest(t *testing.T, handler http.Handler, tlsEnabled bool) (string, *http.Client) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second}
	configureHTTPTransferConnections(s)
	tr := &http.Transport{Proxy: nil}
	scheme := "http"
	if tlsEnabled {
		public, key := frontendNamedMaterial(t, "transfer.test")
		pair, err := tls.X509KeyPair(public, key)
		if err != nil {
			t.Fatal(err)
		}
		s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}}
		listener = tls.NewListener(listener, s.TLSConfig)
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(public) {
			t.Fatal("synthetic certificate")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "transfer.test", MinVersion: tls.VersionTLS12}
		scheme = "https"
	}
	served := make(chan error, 1)
	go func() { served <- s.Serve(listener) }()
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		s.Close()
		if err := <-served; err != nil && err != http.ErrServerClosed {
			t.Error(err)
		}
	})
	return scheme + "://" + listener.Addr().String(), &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestHTTPTransferBodyEOFChunkedTrailers(t *testing.T) {
	f := &forward{}
	leases := make(chan *httpTransferLease, 1)
	failures := make(chan error, 2)
	url, _ := serveHTTPTransferTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, l, err := beginHTTPTransfer(w, r, f, transferPolicy())
		if err != nil {
			failures <- err
			return
		}
		completed := false
		defer func() { l.FinishHandler(completed) }()
		leases <- l
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != "ab" || r.Trailer.Get("X-End") != "yes" {
			failures <- fmt.Errorf("chunked body=%q trailer=%q err=%v", got, r.Trailer.Get("X-End"), err)
			return
		}
		io.WriteString(w, "ok")
		completed = true
	}), false)
	conn, err := net.Dial("tcp4", strings.TrimPrefix(url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: transfer.test\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n2\r\nab\r\n0\r\nX-End: yes\r\n")
	if err != nil {
		t.Fatal(err)
	}
	var l *httpTransferLease
	select {
	case l = <-leases:
	case err := <-failures:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("handler missing")
	}
	time.Sleep(20 * time.Millisecond)
	if l.UploadComplete() {
		t.Fatal("zero chunk/trailer without final EOF completed upload")
	}
	if _, err = io.WriteString(conn, "\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || string(body) != "ok" {
		t.Fatalf("response %q %v", body, err)
	}
	transferResult(t, l, "", true)
	select {
	case err := <-failures:
		t.Fatal(err)
	default:
	}
}

func TestHTTPTransferCompletionEvidenceHealthyCloseHTTPAndTLS(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprint("tls=", secure), func(t *testing.T) {
			f := &forward{}
			leases := make(chan *httpTransferLease, 1)
			failures := make(chan error, 1)
			url, client := serveHTTPTransferTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, l, err := beginHTTPTransfer(w, r, f, transferPolicy())
				if err != nil {
					failures <- err
					return
				}
				defer l.FinishHandler(true)
				w.Header().Set("Connection", "close")
				io.WriteString(w, "healthy close")
				leases <- l
			}), secure)
			res, err := client.Get(url)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || string(body) != "healthy close" {
				t.Fatalf("response %q %v", body, err)
			}
			select {
			case l := <-leases:
				transferResult(t, l, "http_transfer_completion_unverified", false)
			case err := <-failures:
				t.Fatal(err)
			case <-time.After(time.Second):
				t.Fatal("lease missing")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.httpTransfers) != 0 || f.httpStats.Responses != 0 || f.httpStats.Failures != 0 || f.httpStats.Rejected != 0 {
				t.Fatal("neutral completion leaked or changed counters")
			}
		})
	}
}

type transferOneConnListener struct {
	conn     net.Conn
	mu       sync.Mutex
	accepted bool
	done     chan struct{}
	once     sync.Once
}

func (l *transferOneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	first := !l.accepted
	l.accepted = true
	l.mu.Unlock()
	if first {
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *transferOneConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *transferOneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type transferWriteSignalConn struct {
	net.Conn
	writing chan struct{}
	once    sync.Once
}

func (c *transferWriteSignalConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	return c.Conn.Write(p)
}

func TestHTTPTransferFinishingLeaseRealFinalFlush(t *testing.T) {
	for _, abort := range []bool{false, true} {
		t.Run(fmt.Sprint("explicit-abort=", abort), func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			observed := &transferWriteSignalConn{Conn: a, writing: make(chan struct{})}
			listener := &transferOneConnListener{conn: observed, done: make(chan struct{})}
			f := &forward{}
			leases := make(chan *httpTransferLease, 1)
			failures := make(chan error, 1)
			s := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, l, err := beginHTTPTransfer(deadlineForbiddenWriter{w}, r, f, transferPolicy())
				if err != nil {
					failures <- err
					return
				}
				defer l.FinishHandler(true)
				// This fits net/http's response buffer: the socket Write happens
				// only in finishRequest, after handler return and context cancel.
				io.WriteString(w, "buffered final response")
				leases <- l
			})}
			configureHTTPTransferConnections(s)
			served := make(chan error, 1)
			go func() { served <- s.Serve(listener) }()
			defer func() { s.Close(); a.Close(); <-served }()
			b.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := io.WriteString(b, "GET / HTTP/1.1\r\nHost: transfer.test\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			var l *httpTransferLease
			select {
			case l = <-leases:
			case err := <-failures:
				t.Fatal(err)
			case <-time.After(time.Second):
				t.Fatal("lease missing")
			}
			select {
			case <-observed.writing:
			case <-time.After(time.Second):
				t.Fatal("final flush did not start")
			}
			l.connection.mu.Lock()
			finishing := l.handlerCompleted && !l.requestActive && l.totalWatch != nil
			l.connection.mu.Unlock()
			if !finishing {
				t.Fatal("final socket flush not covered by finishing lease")
			}
			noTransferResult(t, l)
			want := "http_transfer_completion_unverified"
			if abort {
				f.abortHTTPTransfers("http_transfer_aborted")
				want = "http_transfer_aborted"
			} else {
				// Only the synthetic peer knows final Write failed. The runtime
				// receives Closed, not Go's private write error or a fake callback.
				b.Close()
			}
			transferResult(t, l, want, false)
			f.mu.Lock()
			n := len(f.httpTransfers)
			f.mu.Unlock()
			if n != 0 {
				t.Fatal("final-flush lease leaked")
			}
			l.connection.connections.mu.Lock()
			n = len(l.connection.connections.connections)
			l.connection.connections.mu.Unlock()
			// Completion is emitted before the enclosing Closed hook removes the
			// connection entry; wait for that hook rather than assuming timing.
			deadline := time.Now().Add(time.Second)
			for n != 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
				l.connection.connections.mu.Lock()
				n = len(l.connection.connections.connections)
				l.connection.connections.mu.Unlock()
			}
			if n != 0 {
				t.Fatal("final-flush connection owner leaked")
			}
		})
	}
}

func TestHTTPTransferBodyEOFRepeatedAfterDeadline(t *testing.T) {
	h := newTransferHarness(t)
	r, l := h.begin(t, io.NopCloser(strings.NewReader("")))
	if _, err := r.Body.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
	time.Sleep(time.Until(l.uploadDeadline) + time.Millisecond)
	if _, err := r.Body.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("completed body was retroactively expired: %v", err)
	}
	if h.conn.closes.Load() != 0 {
		t.Fatal("repeated EOF closed a completed upload")
	}
	l.FinishHandler(true)
	h.server.ConnState(h.conn, http.StateIdle)
	transferResult(t, l, "", true)
}

type transferTLSCloseSignal struct {
	net.Conn
	armed   atomic.Bool
	writing chan struct{}
	once    sync.Once
}

func (c *transferTLSCloseSignal) Write(p []byte) (int, error) {
	if c.armed.Load() {
		c.once.Do(func() { close(c.writing) })
	}
	return c.Conn.Write(p)
}

func TestHTTPTransferFinishingLeaseTLSClosingAbort(t *testing.T) {
	a, b := net.Pipe()
	signal := &transferTLSCloseSignal{Conn: a, writing: make(chan struct{})}
	public, key := frontendNamedMaterial(t, "transfer.test")
	pair, err := tls.X509KeyPair(public, key)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(public) {
		t.Fatal("certificate")
	}
	serverTLS := tls.Server(signal, &tls.Config{Certificates: []tls.Certificate{pair}, SessionTicketsDisabled: true, MinVersion: tls.VersionTLS12})
	clientTLS := tls.Client(b, &tls.Config{RootCAs: roots, ServerName: "transfer.test", MinVersion: tls.VersionTLS12})
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	handshaken := make(chan error, 1)
	go func() { handshaken <- serverTLS.HandshakeContext(ctx) }()
	if err := clientTLS.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-handshaken; err != nil {
		t.Fatal(err)
	}
	s := &http.Server{}
	configureHTTPTransferConnections(s)
	requestCtx := s.ConnContext(context.WithValue(context.Background(), http.ServerContextKey, s), serverTLS)
	s.ConnState(serverTLS, http.StateActive)
	f := &forward{}
	_, l, err := beginHTTPTransfer(httptest.NewRecorder(), httptest.NewRequest("GET", "https://transfer.test", nil).WithContext(requestCtx), f, transferPolicy())
	if err != nil {
		t.Fatal(err)
	}
	l.FinishHandler(true)
	signal.armed.Store(true)
	tlsClosed := make(chan error, 1)
	go func() { tlsClosed <- serverTLS.Close() }()
	defer func() { a.Close(); b.Close(); s.ConnState(serverTLS, http.StateClosed) }()
	select {
	case <-signal.writing:
	case <-time.After(time.Second):
		t.Fatal("synthetic TLS close did not begin")
	}
	l.Abort("http_transfer_aborted")
	select {
	case <-tlsClosed:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("abort did not interrupt already-started TLS Close")
	}
	s.ConnState(serverTLS, http.StateClosed)
	transferResult(t, l, "http_transfer_aborted", false)
}

// Review regression: all hook substitution and reconfiguration happen before
// an accepted connection exists. A rejected transfer must not leak its owner.
func TestHTTPTransferRuntimeOwnershipPreServeMixedStateOwner(t *testing.T) {
	server, other := &http.Server{}, &http.Server{}
	configureHTTPTransferConnections(server)
	configureHTTPTransferConnections(other)
	original := server.ConnState
	server.ConnState = other.ConnState
	configureHTTPTransferConnections(server)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	defer original(a, http.StateClosed)
	ctx := server.ConnContext(context.WithValue(context.Background(), http.ServerContextKey, server), a)
	owner := ctx.Value(httpTransferConnectionKey{}).(*httpTransferConnection)
	server.ConnState(a, http.StateNew)
	server.ConnState(a, http.StateActive)
	_, l, err := beginHTTPTransfer(nil, httptest.NewRequest("GET", "http://example.test/", nil).WithContext(ctx), &forward{}, transferPolicy())
	if err == nil || l != nil {
		t.Fatal("mismatched hooks did not fail closed")
	}
	server.ConnState(a, http.StateClosed)
	owner.connections.mu.Lock()
	retained := len(owner.connections.connections)
	owner.connections.mu.Unlock()
	if retained != 0 {
		t.Fatalf("configure treated mixed receiver hooks as installed; rejected transfer but retained %d closed connection owners", retained)
	}
}

func TestHTTPTransferRuntimeOwnershipPairedHooks(t *testing.T) {
	for _, change := range []string{"intact", "foreign state", "foreign context", "foreign pair", "missing state", "missing context"} {
		t.Run(change, func(t *testing.T) {
			contextCalls, stateCalls := [2]int{}, [2]int{}
			servers := [2]*http.Server{{}, {}}
			for i, s := range servers {
				s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
					contextCalls[i]++
					if _, ok := c.(*httpTransferHookOwnerQuery); ok {
						t.Fatal("owner query reached context observer")
					}
					return ctx
				}
				s.ConnState = func(c net.Conn, state http.ConnState) {
					stateCalls[i]++
					if _, ok := c.(*httpTransferHookOwnerQuery); ok {
						t.Fatal("owner query reached state observer")
					}
				}
				configureHTTPTransferConnections(s)
			}
			server, other := servers[0], servers[1]
			originalA, originalB := httpTransferHooksOwner(server), httpTransferHooksOwner(other)
			switch change {
			case "foreign state":
				server.ConnState = other.ConnState
			case "foreign context":
				server.ConnContext = other.ConnContext
			case "foreign pair":
				server.ConnContext = other.ConnContext
				server.ConnState = other.ConnState
			case "missing state":
				server.ConnState = nil
			case "missing context":
				server.ConnContext = nil
			}
			if got := httpTransferHooksInstalled(server); got != (change == "intact") {
				t.Fatalf("mixed owner detection=%v", got)
			}
			configureHTTPTransferConnections(server)
			repaired := httpTransferHooksOwner(server)
			if repaired == nil {
				t.Fatal("configuration did not install a paired cleanup owner")
			}
			configureHTTPTransferConnections(server)
			if httpTransferHooksOwner(server) != repaired {
				t.Fatal("reconfiguration was not idempotent")
			}
			if contextCalls != [2]int{} || stateCalls != [2]int{} {
				t.Fatal("ownership inspection invoked external observers")
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx := server.ConnContext(context.WithValue(context.Background(), http.ServerContextKey, server), a)
			c := ctx.Value(httpTransferConnectionKey{}).(*httpTransferConnection)
			if c.conn != a || c.connections != repaired {
				t.Fatal("accepted socket identity or cleanup ownership changed")
			}
			server.ConnState(a, http.StateNew)
			server.ConnState(a, http.StateActive)
			f := &forward{}
			_, l, err := beginHTTPTransfer(nil, httptest.NewRequest("GET", "http://example.test", nil).WithContext(ctx), f, transferPolicy())
			if change == "intact" {
				if err != nil {
					t.Fatal(err)
				}
				l.FinishHandler(true)
			} else if err == nil || l != nil {
				t.Fatal("partially replaced ownership did not fail closed")
			}
			server.ConnState(a, http.StateClosed)
			if l != nil {
				transferResult(t, l, "http_transfer_completion_unverified", false)
			}
			for _, owner := range []*httpTransferConnections{originalA, originalB, repaired} {
				owner.mu.Lock()
				n := len(owner.connections)
				owner.mu.Unlock()
				if n != 0 {
					t.Fatalf("superseded/current owner leaked %d closed connections", n)
				}
			}
			wantContext, wantState := [2]int{1, 0}, [2]int{3, 0}
			switch change {
			case "foreign state":
				wantState = [2]int{0, 3}
			case "foreign context":
				wantContext = [2]int{0, 1}
			case "foreign pair":
				wantContext = [2]int{0, 1}
				wantState = [2]int{0, 3}
			case "missing state":
				wantState = [2]int{}
			case "missing context":
				wantContext = [2]int{}
			}
			if contextCalls != wantContext || stateCalls != wantState {
				t.Fatalf("observer calls context=%v state=%v; want %v %v", contextCalls, stateCalls, wantContext, wantState)
			}
		})
	}
}

func TestHTTPTransferRuntimeOwnershipUnrepairedMixedPair(t *testing.T) {
	server, other := &http.Server{}, &http.Server{}
	configureHTTPTransferConnections(server)
	configureHTTPTransferConnections(other)
	owner := httpTransferHooksOwner(server)
	server.ConnState = other.ConnState
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx := server.ConnContext(context.WithValue(context.Background(), http.ServerContextKey, server), a)
	if ctx.Value(httpTransferConnectionKey{}) != nil {
		t.Fatal("unpaired context hook registered an unreachable owner")
	}
	server.ConnState(a, http.StateActive)
	_, l, err := beginHTTPTransfer(nil, httptest.NewRequest("GET", "http://example.test", nil).WithContext(ctx), &forward{}, transferPolicy())
	if err == nil || l != nil {
		t.Fatal("unrepaired hook pair admitted transfer")
	}
	server.ConnState(a, http.StateClosed)
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if len(owner.connections) != 0 {
		t.Fatal("unrepaired mixed pair retained a closed connection")
	}
}

// Live hook mutation is not supported, but a synchronous pre-admission check
// must still compare the actual bound owner, rather than only method code.
func TestHTTPTransferRuntimeOwnershipRejectsChangedBoundOwner(t *testing.T) {
	h := newTransferHarness(t)
	other := &http.Server{}
	configureHTTPTransferConnections(other)
	original := h.server.ConnState
	h.server.ConnState = other.ConnState
	defer func() { h.server.ConnState = original }()
	_, l, err := beginHTTPTransfer(nil, h.request(http.NoBody), h.owner, transferPolicy())
	if err == nil || l != nil {
		t.Fatal("bound state owner substitution admitted transfer")
	}
}

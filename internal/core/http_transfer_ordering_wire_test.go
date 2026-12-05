package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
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

type transferWireGate struct {
	release chan struct{}
	once    sync.Once
}

func (g *transferWireGate) open() { g.once.Do(func() { close(g.release) }) }

type transferWireEntry struct{ oldEnded, callbackReturned bool }
type transferOrderingFixture struct {
	owner            *forward
	address          string
	secure           *tls.Config
	gates            map[string]*transferWireGate
	nextEntered      chan transferWireEntry
	accepted         atomic.Int32
	mu               sync.Mutex
	prior            *httpTransferLease
	callbackReturned <-chan struct{}
	dispatches       atomic.Int32
}

func transferWireClosed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// Actual TCP/TLS and the actual product proxy/server. No ConnState event,
// response/diagnostic event or Completion event is synthesized by this fixture.
func newTransferOrderingFixture(t *testing.T, useTLS bool) *transferOrderingFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	f := &transferOrderingFixture{gates: map[string]*transferWireGate{}, nextEntered: make(chan transferWireEntry, 1)}
	for _, path := range []string{"/first", "/next", "/warm", "/new", "/after"} {
		f.gates[path] = &transferWireGate{release: make(chan struct{})}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.dispatches.Add(1)
		if r.URL.Path == "/next" {
			f.mu.Lock()
			old, returned := f.prior, f.callbackReturned
			f.mu.Unlock()
			entry := transferWireEntry{callbackReturned: transferWireClosed(returned)}
			if old != nil {
				entry.oldEnded = transferWireClosed(old.endDone)
			}
			f.nextEntered <- entry
		}
		status := 200
		if r.URL.Path == "/new" {
			status = 201
		}
		if r.URL.Path == "/after" {
			status = 202
		}
		w.Header().Set("Content-Length", "32768")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(status)
		source := newTransferWireBody(r.Context(), transferWireBuffer, 0)
		defer source.Close()
		buffer := make([]byte, transferWireBuffer)
		if _, err := io.CopyBuffer(w, io.LimitReader(source, transferWireBuffer/2), buffer); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		if gate := f.gates[r.URL.Path]; gate != nil {
			select {
			case <-gate.release:
			case <-ctx.Done():
			case <-r.Context().Done():
			}
		}
		_, _ = io.CopyBuffer(w, source, buffer)
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(cancel)
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.address = raw.Addr().String()
	var listener net.Listener = raw
	if useTLS {
		public, key := frontendNamedMaterial(t, "business.test")
		pair, err := tls.X509KeyPair(public, key)
		if err != nil {
			raw.Close()
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(public) {
			raw.Close()
			t.Fatal("owned ordering root")
		}
		listener = tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
		f.secure = &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	}
	policy := transferPolicy()
	spec := Spec{Name: "wire-ordering", Kind: "http", Listen: f.address, Target: strings.TrimPrefix(upstream.URL, "http://"), Enabled: true, HTTPTransfer: &policy}
	owner := &forward{spec: spec, target: spec.Target, kind: "http", l: listener, conns: map[net.Conn]bool{}, tunnels: map[*websocketTunnel]bool{}}
	server, err := owner.httpServer()
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	owner.server = server
	f.owner = owner
	server.ConnContext = func(ctx context.Context, c net.Conn) context.Context { f.accepted.Add(1); return ctx }
	configureHTTPTransferConnections(server)
	assertHTTPTransferServerHooks(t, server)
	served := make(chan struct{})
	go func() { defer close(served); _ = server.Serve(listener) }()
	t.Cleanup(func() {
		cancel()
		for _, gate := range f.gates {
			gate.open()
		}
		owner.close()
		select {
		case <-served:
		case <-time.After(time.Second):
			t.Error("owned ordering server did not stop")
		}
	})
	return f
}

func (f *transferOrderingFixture) dial(t *testing.T) net.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp4", f.address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = raw.SetDeadline(time.Now().Add(7 * time.Second)); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if f.secure != nil {
		secure := tls.Client(raw, f.secure.Clone())
		if err = secure.Handshake(); err != nil {
			raw.Close()
			t.Fatal(err)
		}
		return secure
	}
	return raw
}
func (f *transferOrderingFixture) send(t *testing.T, c net.Conn, b *bufio.Reader, path string, closeConnection bool) *http.Response {
	t.Helper()
	closeHeader := ""
	if closeConnection {
		closeHeader = "Connection: close\r\n"
	}
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", path, f.address, closeHeader); err != nil {
		t.Fatal(err)
	}
	return transferOrderingResponse(t, b)
}
func transferOrderingResponse(t *testing.T, b *bufio.Reader) *http.Response {
	t.Helper()
	response, err := http.ReadResponse(b, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal("owned ordering response", err)
	}
	return response
}
func transferOrderingVector(t *testing.T, response *http.Response, status int) {
	t.Helper()
	got := transferWireRead(response.Body, transferWireBuffer)
	response.Body.Close()
	if response.StatusCode != status || got.Err != nil || got.Bytes != transferWireBuffer || got.SHA256 != transferWireExpected(transferWireBuffer) {
		t.Fatalf("ordering vector incomplete: status=%d bytes=%d error=%T", response.StatusCode, got.Bytes, got.Err)
	}
}
func transferOrderingLease(t *testing.T, f *forward, except *httpTransferLease) *httpTransferLease {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var found *httpTransferLease
	for lease := range f.httpTransfers {
		if lease == except {
			continue
		}
		if found != nil {
			t.Fatal("more than one controlled newer lease")
		}
		found = lease
	}
	if found == nil {
		t.Fatal("controlled request did not retain its actual lease")
	}
	return found
}

type transferHeldCallback struct {
	entered, release, returned chan struct{}
	once                       sync.Once
	expired                    atomic.Bool
}

func (h *transferHeldCallback) open() { h.once.Do(func() { close(h.release) }) }

// An EOF GET has no upload timer. Add a test-owned already-started callback in
// that unused cleanup slot without stopping/replacing the real total timer,
// changing socket deadlines or changing policy. Only actual net/http Idle or
// Closed drives endLease and must drain this real time.AfterFunc callback.
func holdTransferEndingCallback(t *testing.T, lease *httpTransferLease) *transferHeldCallback {
	t.Helper()
	h := &transferHeldCallback{entered: make(chan struct{}), release: make(chan struct{}), returned: make(chan struct{})}
	t.Cleanup(h.open)
	lease.connection.mu.Lock()
	if !lease.bodyEOF || lease.uploadWatch != nil || lease.ending {
		lease.connection.mu.Unlock()
		t.Fatal("EOF callback slot was not unused and active")
	}
	lease.uploadWatch = newHTTPTransferTimer(time.Now(), func() {
		close(h.entered)
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		select {
		case <-h.release:
		case <-timer.C:
			h.expired.Store(true)
		}
		lease.Abort("http_transfer_total_timeout") // late, while ending: exact old lease only.
		close(h.returned)
	})
	lease.connection.mu.Unlock()
	select {
	case <-h.entered:
	case <-time.After(time.Second):
		t.Fatal("owned ending callback did not start")
	}
	return h
}
func transferAssertEndingHeld(t *testing.T, lease *httpTransferLease, h *transferHeldCallback, state http.ConnState) {
	t.Helper()
	awaitTransferEnding(t, lease)
	lease.connection.mu.Lock()
	actual, completed, active := lease.connection.state, lease.handlerCompleted, lease.requestActive
	lease.connection.mu.Unlock()
	if actual != state || !completed || active || transferWireClosed(lease.endDone) || transferWireClosed(h.returned) || h.expired.Load() {
		t.Fatal("real handler did not enter the controlled unfinished ending barrier")
	}
}

func TestHTTPTransferWireEndingPipelineBarrier(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls-%t", useTLS), func(t *testing.T) {
			f := newTransferOrderingFixture(t, useTLS)
			c := f.dial(t)
			defer c.Close()
			b := bufio.NewReader(c)
			// Both complete requests have already reached the same TCP/TLS connection.
			if _, err := fmt.Fprintf(c, "GET /first HTTP/1.1\r\nHost: %s\r\n\r\nGET /next HTTP/1.1\r\nHost: %s\r\n\r\n", f.address, f.address); err != nil {
				t.Fatal(err)
			}
			first := transferOrderingResponse(t, b)
			old := transferOrderingLease(t, f.owner, nil)
			if _, actualTLS := old.connection.conn.(*tls.Conn); actualTLS != useTLS {
				t.Fatal("actual accepted TLS type changed")
			}
			held := holdTransferEndingCallback(t, old)
			f.mu.Lock()
			f.prior, f.callbackReturned = old, held.returned
			f.mu.Unlock()
			f.gates["/first"].open()
			transferOrderingVector(t, first, 200)
			transferAssertEndingHeld(t, old, held, http.StateIdle)
			// The handler has now returned and the callback is running: unlike ordinary
			// active-handler serialization, this tests the actual ending interval.
			select {
			case <-f.nextEntered:
				t.Fatal("pre-sent request dispatched before ending callback drained")
			case <-time.After(50 * time.Millisecond):
			}
			held.open()
			transferKeepEnded(t, old)
			second := transferOrderingResponse(t, b)
			next := transferOrderingLease(t, f.owner, nil)
			var entry transferWireEntry
			select {
			case entry = <-f.nextEntered:
			case <-time.After(time.Second):
				t.Fatal("second request never dispatched")
			}
			if !entry.oldEnded || !entry.callbackReturned || held.expired.Load() || next == old || next.connection != old.connection {
				t.Fatal("second handler entered before real ending barrier or did not reuse the exact connection")
			}
			f.gates["/next"].open()
			transferOrderingVector(t, second, 200)
			transferKeepEnded(t, next)
			if f.accepted.Load() != 1 || f.dispatches.Load() != 2 {
				t.Fatal("pipeline redial or replay")
			}
			t.Logf("sourceID=%s acceptedTLS=%t oneActualConnection=true preSentRequests=2 firstHandlerReturned=true endingCallbackHeld=true secondEntryAfterEndDone=true secondEntryAfterCallbackReturn=true successfulReuse=true dispatches=2", transferWireOrdinarySource, useTLS)
		})
	}
}

func transferOrderingToken(t *testing.T, f *forward) *httpTransferDiagnostic {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	token := f.httpDiagnosticTransfer
	if token == nil || !token.responded || token.terminal {
		t.Fatal("live wire response did not publish a pending diagnostic token")
	}
	return token
}
func transferOrderingConsumerDone(t *testing.T, token *httpTransferDiagnostic) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		token.owner.mu.Lock()
		done := token.terminal
		token.owner.mu.Unlock()
		if done {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("sole product Completion consumer did not finish")
}

func TestHTTPTransferWireLateCompletionAttribution(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls-%t", useTLS), func(t *testing.T) {
			f := newTransferOrderingFixture(t, useTLS)
			oldConn := f.dial(t)
			defer oldConn.Close()
			oldReader := bufio.NewReader(oldConn)
			oldResponse := f.send(t, oldConn, oldReader, "/first", true)
			old := transferOrderingLease(t, f.owner, nil)
			oldToken := transferOrderingToken(t, f.owner)
			if _, actualTLS := old.connection.conn.(*tls.Conn); actualTLS != useTLS {
				t.Fatal("actual accepted TLS type changed")
			}
			held := holdTransferEndingCallback(t, old)
			f.gates["/first"].open()
			transferOrderingVector(t, oldResponse, 200)
			transferAssertEndingHeld(t, old, held, http.StateClosed)

			// A second actual connection belongs to the same diagnostic owner. First
			// complete a successful reusable request, then publish the distinct 201
			// response on that exact connection while old's Closed callback is held.
			newerConn := f.dial(t)
			defer newerConn.Close()
			newerReader := bufio.NewReader(newerConn)
			warmResponse := f.send(t, newerConn, newerReader, "/warm", false)
			warm := transferOrderingLease(t, f.owner, old)
			warmToken := transferOrderingToken(t, f.owner)
			if warm.connection == old.connection {
				t.Fatal("independent actual connection was not distinct")
			}
			f.gates["/warm"].open()
			transferOrderingVector(t, warmResponse, 200)
			transferKeepEnded(t, warm)
			transferOrderingConsumerDone(t, warmToken)

			newerResponse := f.send(t, newerConn, newerReader, "/new", false)
			newer := transferOrderingLease(t, f.owner, old)
			newerToken := transferOrderingToken(t, f.owner)
			if newer == warm || newer.connection != warm.connection || newerToken == oldToken || newer.owner != old.owner {
				t.Fatal("same-owner successful reuse and distinct observation were not established")
			}
			transferAssertEndingHeld(t, old, held, http.StateClosed)
			f.owner.mu.Lock()
			oldPending := !oldToken.terminal && oldToken.responded && oldToken.status == 200
			newPending := !newerToken.terminal && newerToken.responded && newerToken.status == 201 && f.owner.httpDiagnosticTransfer == newerToken
			f.owner.mu.Unlock()
			before := f.owner.httpDiagnostics()
			if !oldPending || !newPending || before.Code != "upstream_response" || before.Status != 201 || before.Responses != 3 || before.Failures != 0 || before.Rejected != 0 {
				t.Fatal("newer wire diagnostic did not precede old terminal publication")
			}
			newer.connection.mu.Lock()
			newerActive := !newer.ending && newer.requestActive
			newer.connection.mu.Unlock()
			if !newerActive {
				t.Fatal("newer wire exchange was not overlapping old completion")
			}

			// This is the only release of old's real ending path. Observe the original
			// product consumer through its guarded terminal flag, never by receiving its
			// Completion event or calling diagnostic publication/ConnState ourselves.
			held.open()
			transferKeepEnded(t, old)
			transferOrderingConsumerDone(t, oldToken)
			old.connection.mu.Lock()
			neutral := old.handlerCompleted && old.bodyEOF && old.reason == "" && old.connection.state == http.StateClosed
			old.connection.mu.Unlock()
			f.owner.mu.Lock()
			attributed := f.owner.httpDiagnosticTransfer == newerToken && oldToken.terminal && !oldToken.failed && !newerToken.terminal
			f.owner.mu.Unlock()
			after := f.owner.httpDiagnostics()
			if !neutral || !attributed || after != before || held.expired.Load() {
				t.Fatal("late neutral completion changed newer wire snapshot/counters or escaped its synchronized order")
			}

			// The reused 201 exchange actually completes successfully after consuming
			// the old event. A third exchange on the same socket proves continued reuse.
			f.gates["/new"].open()
			transferOrderingVector(t, newerResponse, 201)
			transferKeepEnded(t, newer)
			transferOrderingConsumerDone(t, newerToken)
			finalResponse := f.send(t, newerConn, newerReader, "/after", false)
			final := transferOrderingLease(t, f.owner, nil)
			finalToken := transferOrderingToken(t, f.owner)
			if final.connection != newer.connection {
				t.Fatal("post-overlap request did not retain the reused connection")
			}
			f.gates["/after"].open()
			transferOrderingVector(t, finalResponse, 202)
			transferKeepEnded(t, final)
			transferOrderingConsumerDone(t, finalToken)
			last := f.owner.httpDiagnostics()
			if f.accepted.Load() != 2 || f.dispatches.Load() != 4 || last.Code != "upstream_response" || last.Status != 202 || last.Responses != 4 || last.Failures != 0 || last.Rejected != 0 {
				t.Fatal("post-overlap actual reuse/attribution/counters changed")
			}
			t.Logf("sourceID=%s acceptedTLS=%t actualConnections=2 sameOwner=true successfulReuse=true newer201BeforeOldTerminal=true oldHandlerReturned=true oldClosedCallbackHeld=true oldNeutralConsumerCompleted=true newerSnapshotAndCountsUnchanged=true newerExchangeCompleted=true postOverlapReuse202=true dispatches=4", transferWireOrdinarySource, useTLS)
		})
	}
}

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
	"testing"
	"time"
)

func revocationAwait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal(what)
	}
}

func revocationBegin(t *testing.T, h *transferHarness, b *businessAuthRuntime) *httpTransferLease {
	t.Helper()
	r, release := b.lease(h.request(http.NoBody), nil)
	t.Cleanup(release)
	_, l, err := beginHTTPTransfer(httptest.NewRecorder(), r, h.owner, transferPolicy())
	if err != nil {
		t.Fatal(err)
	}
	h.leases = append(h.leases, l)
	// Leave a real final-flush lifetime, independent of request cancellation.
	l.FinishHandler(true)
	return l
}

func revocationHoldCallback(t *testing.T, l *httpTransferLease) (<-chan struct{}, func()) {
	t.Helper()
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(proceed) }) }
	t.Cleanup(release)
	l.runtimeWatch.stopAndWait()
	l.connection.mu.Lock()
	l.runtimeWatch = newHTTPTransferContextWatch(l.authority.runtime, func() { close(entered); <-proceed; l.Abort("http_transfer_aborted") })
	l.connection.mu.Unlock()
	return entered, release
}

func TestHTTPTransferRevocationJoinsClose(t *testing.T) {
	for _, ending := range []bool{false, true} {
		t.Run(map[bool]string{false: "callback", true: "ending"}[ending], func(t *testing.T) {
			h := newTransferHarness(t)
			b, _ := syntheticBusinessRuntime(t)
			l := revocationBegin(t, h, b)
			entered, releaseCallback := revocationHoldCallback(t, l)
			h.conn.closeEntered, h.conn.closeRelease = make(chan struct{}), make(chan struct{})
			var once sync.Once
			releaseClose := func() { once.Do(func() { close(h.conn.closeRelease) }) }
			defer releaseClose()
			b.close()
			revocationAwait(t, entered, "authority callback did not start")
			firstDone := make(chan struct{})
			if ending {
				go func() { h.server.ConnState(h.conn, http.StateIdle); close(firstDone) }()
			} else {
				go func() { l.Abort("first-cause"); close(firstDone) }()
			}
			revocationAwait(t, h.conn.closeEntered, "actual close did not start")
			// The ending path has no operations counter. Both paths need the raw join.
			l.connection.mu.Lock()
			if l.reason == "" || (ending && (!l.ending || l.operations != 0)) {
				t.Error("wrong close path")
			}
			reason := l.reason
			joined := make(chan struct{}, 1)
			l.abortJoinObserved = func() { joined <- struct{}{} }
			l.connection.mu.Unlock()
			done := make(chan struct{})
			go func() { l.abortAndWait("replacement"); close(done) }()
			select {
			case <-done:
				t.Fatal("synchronous revoke returned before actual Close completed")
			case <-joined:
			case <-time.After(2 * time.Second):
				t.Fatal("revoke did not reach hard-close join")
			}
			// These are available while actual Close is blocked. Duplicate Abort is
			// intentionally nonjoining, including in the ending path.
			h.owner.mu.Lock()
			h.owner.mu.Unlock()
			b.mu.Lock()
			b.mu.Unlock()
			l.connection.mu.Lock()
			l.connection.mu.Unlock()
			l.Abort("duplicate")
			select {
			case <-done:
				t.Fatal("join returned with Close gate shut")
			default:
			}
			releaseClose()
			revocationAwait(t, done, "revoke failed to join completed Close")
			releaseCallback()
			revocationAwait(t, firstDone, "first closer stuck")
			if h.conn.closes.Load() != 1 {
				t.Fatal("hard close body repeated", h.conn.closes.Load())
			}
			h.server.ConnState(h.conn, http.StateClosed)
			transferResult(t, l, reason, false)
		})
	}
}

func TestHTTPTransferRevocationProactive(t *testing.T) {
	h := newTransferHarness(t)
	b, _ := syntheticBusinessRuntime(t)
	l := revocationBegin(t, h, b)
	entered, release := revocationHoldCallback(t, l)
	b.close()
	revocationAwait(t, entered, "callback not started")
	l.abortAndWait("http_transfer_aborted")
	if h.conn.closes.Load() != 1 {
		t.Fatal("delayed callback prevented proactive hard close")
	}
	// Whole endDone/watch drain is explicitly outside the synchronous contract.
	noTransferResult(t, l)
	release()
	h.server.ConnState(h.conn, http.StateClosed)
	transferResult(t, l, "http_transfer_aborted", false)
}

func TestHTTPTransferRevocationStaleNormalLease(t *testing.T) {
	h := newTransferHarness(t)
	_, old := h.begin(t, http.NoBody)
	old.FinishHandler(true)
	h.server.ConnState(h.conn, http.StateIdle)
	transferResult(t, old, "", true)
	h.server.ConnState(h.conn, http.StateActive)
	_, next := h.begin(t, http.NoBody)
	old.abortAndWait("late-replacement")
	if h.conn.closes.Load() != 0 || old.reason != "" || next.reason != "" {
		t.Fatal("stale normal lease damaged keep-alive successor")
	}
	next.FinishHandler(true)
	h.server.ConnState(h.conn, http.StateIdle)
	transferResult(t, next, "", true)
}

func TestHTTPTransferRevocationReason(t *testing.T) {
	for _, prior := range []bool{false, true} {
		t.Run(map[bool]string{false: "earliest deadline", true: "first cause"}[prior], func(t *testing.T) {
			h := newTransferHarness(t)
			_, l := h.begin(t, http.NoBody)
			l.totalWatch.stopAndWait()
			if prior {
				l.Abort("first-cause")
			}
			l.connection.mu.Lock()
			l.totalDeadline = time.Now().Add(-time.Second)
			l.connection.mu.Unlock()
			l.abortAndWait("replacement")
			want := "http_transfer_total_timeout"
			if prior {
				want = "first-cause"
			}
			h.server.ConnState(h.conn, http.StateClosed)
			transferResult(t, l, want, false)
			if h.conn.closes.Load() != 1 {
				t.Fatal("repeated hard close")
			}
		})
	}
}

func TestHTTPTransferRevocationNormalEnding(t *testing.T) {
	h := newTransferHarness(t)
	b, _ := syntheticBusinessRuntime(t)
	l := revocationBegin(t, h, b)
	// An unused upload watch slot observes cleanup after Idle has established
	// normal completion. It does not synthesize Idle or terminal state.
	stopping, drained := make(chan struct{}), make(chan struct{})
	var release sync.Once
	defer release.Do(func() { close(drained) })
	l.connection.mu.Lock()
	l.uploadWatch = &httpTransferWatch{stop: func() bool { close(stopping); return false }, done: drained}
	l.connection.mu.Unlock()
	done := make(chan struct{})
	go func() { h.server.ConnState(h.conn, http.StateIdle); close(done) }()
	revocationAwait(t, stopping, "normal Idle did not reach cleanup")
	b.close()
	l.abortAndWait("replacement")
	if h.conn.closes.Load() != 0 {
		t.Fatal("normally ending exact lease was closed")
	}
	release.Do(func() { close(drained) })
	revocationAwait(t, done, "normal ending failed to drain")
	transferResult(t, l, "", true)
}

// Matching is runtime context identity, not service, username, or Spec. The
// later generation here is a helper-level concurrency model, not concurrent
// public mutation under Gateway.mu.
func TestBusinessAuthRevocationGenerationScope(t *testing.T) {
	old := newTransferHarness(t)
	b, _ := syntheticBusinessRuntime(t)
	l := revocationBegin(t, old, b)
	entered, releaseCallback := revocationHoldCallback(t, l)
	other := newTransferHarness(t)
	other.owner = old.owner
	independent, _ := syntheticBusinessRuntime(t)
	otherLease := revocationBegin(t, other, independent)
	public := newTransferHarness(t)
	public.owner = old.owner
	_, publicLease := public.begin(t, http.NoBody)
	publicLease.FinishHandler(true)
	late := newTransferHarness(t)
	late.owner = old.owner
	pending, releasePending := b.lease(late.request(http.NoBody), nil)
	defer releasePending()
	old.conn.closeEntered, old.conn.closeRelease = make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseClose := func() { once.Do(func() { close(old.conn.closeRelease) }) }
	defer releaseClose()
	t.Cleanup(func() {
		releaseClose()
		releaseCallback()
		for _, h := range []*transferHarness{old, other, public, late} {
			h.server.ConnState(h.conn, http.StateClosed)
		}
	})
	b.close()
	revocationAwait(t, entered, "old authority callback missing")
	done := make(chan struct{})
	go func() { old.owner.revokeBusinessHTTPTransfers(b.ctx); close(done) }()
	select {
	case <-done:
		t.Fatal("old generation was not synchronously closed")
	case <-old.conn.closeEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("selector did not close old generation")
	}
	// Admission after the snapshot cannot dispatch an old-authority request.
	out, denied, err := beginHTTPTransfer(httptest.NewRecorder(), pending, old.owner, transferPolicy())
	dispatches := 0
	if err == nil {
		dispatches++
		if denied != nil {
			late.leases = append(late.leases, denied)
		}
	}
	if err == nil || denied != nil || out != nil || dispatches != 0 {
		t.Error("late canceled authority admitted payload", err)
	}
	next := newTransferHarness(t)
	next.owner = old.owner
	nextRuntime, _ := syntheticBusinessRuntime(t)
	nextLease := revocationBegin(t, next, nextRuntime)
	releaseClose()
	revocationAwait(t, done, "generation revoke stuck")
	releaseCallback()
	old.server.ConnState(old.conn, http.StateClosed)
	transferResult(t, l, "http_transfer_aborted", false)
	for i, h := range []*transferHarness{other, public, next} {
		lease := []*httpTransferLease{otherLease, publicLease, nextLease}[i]
		if h.conn.closes.Load() != 0 {
			t.Errorf("unrelated authority %d closed", i)
		}
		// Actual underlying transport remains usable, not merely an empty reason.
		sent := make(chan error, 1)
		go func() { _, e := h.conn.Write([]byte("live")); sent <- e }()
		payload := make([]byte, 4)
		h.peer.SetReadDeadline(time.Now().Add(time.Second))
		_, e := io.ReadFull(h.peer, payload)
		if e != nil || string(payload) != "live" {
			t.Errorf("survivor %d lost bytes: %q %v", i, payload, e)
		}
		if e := <-sent; e != nil {
			t.Error(e)
		}
		h.server.ConnState(h.conn, http.StateIdle)
		transferResult(t, lease, "", true)
	}
}

func TestBusinessAuthRevocationExcludedOwnership(t *testing.T) {
	h := newTransferHarness(t)
	b, s := syntheticBusinessRuntime(t)
	r := httptest.NewRequest("GET", "/public/stream", nil).WithContext(h.ctx)
	r.TLS = &tls.ConnectionState{}
	gated, release, ok := b.gate(httptest.NewRecorder(), r, s)
	defer release()
	if !ok {
		t.Fatal("real excluded-path gate denied")
	}
	_, l, e := beginHTTPTransfer(httptest.NewRecorder(), gated, h.owner, transferPolicy())
	if e != nil {
		t.Fatal(e)
	}
	h.leases = append(h.leases, l)
	l.FinishHandler(true)
	if l.authority.runtime != b.ctx || l.authority.session != nil {
		t.Fatal("excluded lifetime changed")
	}
	entered, releaseCallback := revocationHoldCallback(t, l)
	b.close()
	revocationAwait(t, entered, "excluded callback not started")
	h.owner.revokeBusinessHTTPTransfers(b.ctx)
	if h.conn.closes.Load() != 1 {
		t.Error("runtime-owned excluded stream escaped synchronous revoke")
	}
	releaseCallback()
	h.server.ConnState(h.conn, http.StateClosed)
	transferResult(t, l, "http_transfer_aborted", false)
}

// Real loopback TCP/TLS, real credentials and the current product handler and
// registry. Only raw Close is gated. No server ConnState or completion is faked.
func revocationProductTail(t *testing.T, v *visitorReturnGatewayFixture) (*httpTransferLease, *transferTestConn, func()) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Length", "1048576")
			io.WriteString(w, strings.Repeat("s", 65536))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		io.WriteString(w, returnTLSAsset)
	}))
	t.Cleanup(up.Close)
	t.Cleanup(func() { v.g.Close() })
	stopped := copySpec(v.s)
	stopped.Enabled = false
	v.s = v.commit(t, stopped)
	v.s.Target = strings.TrimPrefix(up.URL, "http://")
	v.s = v.commit(t, v.s)
	v.s.Enabled = true
	usersTLSApprove(t, v, usersTLSPair())
	v.g.mu.Lock()
	f := v.g.forwards[v.s.Name]
	v.g.mu.Unlock()
	listenerTCP, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listenerTCP.Close()
	peer, e := net.Dial("tcp", listenerTCP.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	acceptedTCP, e := listenerTCP.Accept()
	if e != nil {
		peer.Close()
		t.Fatal(e)
	}
	raw := &transferTestConn{Conn: acceptedTCP, closeEntered: make(chan struct{}), closeRelease: make(chan struct{})}
	var once sync.Once
	release := func() { once.Do(func() { close(raw.closeRelease) }) }
	pair, e := tls.X509KeyPair(v.cert, v.key)
	if e != nil {
		t.Fatal(e)
	}
	accepted := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(v.cert)
	client := tls.Client(peer, &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12})
	listener := &transferOneConnListener{conn: accepted, done: make(chan struct{})}
	server := &http.Server{Handler: f.server.Handler}
	configureHTTPTransferConnections(server)
	served := make(chan struct{})
	go func() { server.Serve(listener); close(served) }()
	t.Cleanup(func() { release(); acceptedTCP.Close(); peer.Close(); server.Close(); <-served })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e = client.HandshakeContext(ctx); e != nil {
		t.Fatal(e)
	}
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e = fmt.Fprintf(client, "GET /site/stream HTTP/1.1\r\nHost: %s\r\nAuthorization: %s\r\n\r\n", v.s.HTTPHost, usersTLSHeaders(usersTLSPair()[0]).Get("Authorization")); e != nil {
		t.Fatal(e)
	}
	response, e := http.ReadResponse(bufio.NewReader(client), nil)
	if e != nil {
		t.Fatal(e)
	}
	if response.StatusCode != 200 {
		t.Fatal("real product stream denied", response.StatusCode)
	}
	first := make([]byte, 1)
	if _, e = io.ReadFull(response.Body, first); e != nil || first[0] != 's' {
		t.Fatal("upstream payload not admitted", e)
	}
	client.SetDeadline(time.Time{})
	f.mu.Lock()
	var l *httpTransferLease
	for lease := range f.httpTransfers {
		if lease.connection.conn == accepted {
			l = lease
			break
		}
	}
	f.mu.Unlock()
	if l == nil {
		t.Fatal("real admitted product lease missing")
	}
	return l, raw, release
}

func TestBusinessAuthReplacementHardCloseBarrier(t *testing.T) {
	v := usersTLSFixture(t, "single", "basic")
	l, raw, release := revocationProductTail(t, v)
	finishSibling := revocationSiblingStream(t, v)
	// Deterministically put the ordinary callback path in Close before Execute.
	// This is a controlled transport-failure Abort, not a replacement for the
	// real old-runtime cancellation performed by Execute below.
	abortDone := make(chan struct{})
	go func() { l.Abort("upstream_unavailable"); close(abortDone) }()
	revocationAwait(t, raw.closeEntered, "ordinary abort did not reach raw TLS Close")
	joined := make(chan struct{}, 1)
	l.connection.mu.Lock()
	l.abortJoinObserved = func() { joined <- struct{}{} }
	l.connection.mu.Unlock()
	plan := userPlan(t, v.g, v.p, v.s, []BusinessAuthUserInput{{"replacement-first", usersSecret}, {"replacement-second", secondUsersSecret}})
	type result struct {
		job Job
		err error
	}
	resultCh := make(chan result, 1)
	go func() { job, e := v.g.Execute(v.p, plan.ID, NewID()); resultCh <- result{job, e} }()
	select {
	case r := <-resultCh:
		t.Fatalf("Execute returned before actual Close completed: %s %v", r.job.Status, r.err)
	case <-joined:
	case <-time.After(2 * time.Second):
		t.Fatal("Execute did not reach exact-lease close join")
	}
	// Runtime invalidation is real and its mutex is not retained during join.
	l.connection.mu.Lock()
	old := l.authority.runtime
	l.connection.mu.Unlock()
	if old.Err() == nil {
		t.Error("old authority not invalidated before join")
	}
	l.owner.mu.Lock()
	l.owner.mu.Unlock()
	select {
	case <-resultCh:
		t.Fatal("Execute passed pending actual Close")
	default:
	}
	release()
	revocationAwait(t, abortDone, "ordinary callback Close stuck")
	select {
	case r := <-resultCh:
		if r.err != nil || r.job.Status != "succeeded" {
			t.Fatal(r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Execute did not finish after Close")
	}
	transferAwaitEnded(t, l)
	finishSibling()
	// The replacement retains the real shared listener and new authority works.
	res, body := visitorTLSCall(t, v.client, v.s.HTTPHost, "GET", "/site/deep/report.txt", nil, usersTLSHeaders(BusinessAuthUserInput{"replacement-first", usersSecret}))
	usersTLSTrust(t, res)
	if res.StatusCode != 200 || body != returnTLSAsset {
		t.Fatal("replacement or listener unavailable", res.StatusCode, body)
	}
}

// Independent service on the actual shared TLS listener remains capable of
// finishing its original body across replacement of another service's grant.
func revocationSiblingStream(t *testing.T, v *visitorReturnGatewayFixture) func() {
	t.Helper()
	proceed := make(chan struct{})
	prefixBody := strings.Repeat("f", 65536)
	var once sync.Once
	release := func() { once.Do(func() { close(proceed) }) }
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "65541")
		io.WriteString(w, prefixBody)
		w.(http.Flusher).Flush()
		select {
		case <-proceed:
			io.WriteString(w, "-last")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(up.Close)
	t.Cleanup(release)
	s := copySpec(v.s)
	s.Name = "revocation-sibling"
	s.HTTPAuth = nil
	s.HTTPPathPrefix = "/neighbor"
	s.Target = strings.TrimPrefix(up.URL, "http://")
	s = v.commit(t, s)
	client := returnTrustedClient(t, v.cert, s.Listen)
	res, e := client.Get("https://" + s.HTTPHost + "/neighbor/stream")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { res.Body.Close() })
	usersTLSTrust(t, res)
	if res.StatusCode != 200 {
		t.Fatal("sibling stream rejected", res.StatusCode)
	}
	prefix := make([]byte, 1)
	if _, e = io.ReadFull(res.Body, prefix); e != nil || string(prefix) != "f" {
		t.Fatal("sibling first bytes", e)
	}
	v.g.mu.Lock()
	sibling := v.g.forwards[s.Name]
	shared := v.g.httpListeners[s.Listen]
	v.g.mu.Unlock()
	sibling.mu.Lock()
	count := len(sibling.httpTransfers)
	sibling.mu.Unlock()
	if count != 1 {
		t.Fatal("sibling was not an active transfer", count)
	}
	return func() {
		t.Helper()
		release()
		tail, e := io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil || string(tail) != prefixBody[1:]+"-last" {
			t.Fatal("unrelated shared-listener body interrupted", string(tail), e)
		}
		v.g.mu.Lock()
		same := v.g.forwards[s.Name] == sibling && v.g.httpListeners[s.Listen] == shared
		v.g.mu.Unlock()
		if !same {
			t.Fatal("replacement changed unrelated service or shared listener")
		}
	}
}

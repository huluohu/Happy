package core

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"reflect"
	"sync"
	"time"
)

type httpTransferConnectionKey struct{}
type httpTransferLeaseKey struct{}

// The hooks own the actual accepted connection. In particular, a *tls.Conn is
// never hidden behind a wrapper; net/http still owns handshake and TLS state.
type httpTransferConnections struct {
	server          *http.Server
	hooksRejected   bool
	previousContext func(context.Context, net.Conn) context.Context
	previousState   func(net.Conn, http.ConnState)
	mu              sync.Mutex
	connections     map[net.Conn]*httpTransferConnection
}

type httpTransferConnection struct {
	connections *httpTransferConnections
	conn        net.Conn
	mu          sync.Mutex
	changed     *sync.Cond
	state       http.ConnState
	closed      bool
	current     *httpTransferLease
	hardClose   sync.Once
}

// A metadata-only query, never an accepted socket or a socket wrapper. Only
// our recognized method entry points receive it, and they return before any
// connection registration, I/O or external observer invocation.
type httpTransferHookOwnerQuery struct {
	net.Conn
	owner *httpTransferConnections
}

// Install before Serve, just like the Server hooks themselves. A partial or
// mixed replacement of our hooks gets a coherent cleanup pair but remains
// fail-closed for transfers. Repeating this installation is a no-op, including
// for a rejected configuration; no process-global retaining registry is needed.
func configureHTTPTransferConnections(s *http.Server) {
	if s == nil || httpTransferHooksInstalled(s) {
		return
	}
	previousContextOwner := httpTransferContextHookOwner(s.ConnContext)
	previousStateOwner := httpTransferStateHookOwner(s.ConnState)
	owner := &httpTransferConnections{
		server: s, hooksRejected: previousContextOwner != nil || previousStateOwner != nil,
		previousContext: s.ConnContext, previousState: s.ConnState,
		connections: make(map[net.Conn]*httpTransferConnection),
	}
	s.ConnContext = owner.connContext
	s.ConnState = owner.connState
}

func httpTransferContextHookOwner(hook func(context.Context, net.Conn) context.Context) *httpTransferConnections {
	marker := &httpTransferConnections{}
	if hook == nil || reflect.ValueOf(hook).Pointer() != reflect.ValueOf(marker.connContext).Pointer() {
		return nil
	}
	query := &httpTransferHookOwnerQuery{}
	hook(context.Background(), query)
	return query.owner
}

func httpTransferStateHookOwner(hook func(net.Conn, http.ConnState)) *httpTransferConnections {
	marker := &httpTransferConnections{}
	if hook == nil || reflect.ValueOf(hook).Pointer() != reflect.ValueOf(marker.connState).Pointer() {
		return nil
	}
	query := &httpTransferHookOwnerQuery{}
	hook(query, http.StateNew)
	return query.owner
}

// The entry-point comparison above only establishes that a hook implements our
// side-effect-free query protocol. It is not an owner-identity comparison: the
// returned receiver identities must agree with each other and with this server.
func httpTransferHooksOwner(s *http.Server) *httpTransferConnections {
	if s == nil {
		return nil
	}
	owner := httpTransferContextHookOwner(s.ConnContext)
	if owner == nil || owner.server != s || httpTransferStateHookOwner(s.ConnState) != owner {
		return nil
	}
	return owner
}

func httpTransferHooksInstalled(s *http.Server) bool { return httpTransferHooksOwner(s) != nil }

func (o *httpTransferConnections) connContext(ctx context.Context, conn net.Conn) context.Context {
	if query, ok := conn.(*httpTransferHookOwnerQuery); ok {
		query.owner = o
		return ctx
	}
	if o.previousContext != nil {
		ctx = o.previousContext(ctx, conn)
	}
	// A superseded or foreign context hook may remain in an observer chain.
	// Forward its original observer, but never register an owner that the
	// currently paired state hook cannot reach and retire.
	if ctx.Value(http.ServerContextKey) != o.server || httpTransferHooksOwner(o.server) != o {
		return ctx
	}
	c := &httpTransferConnection{connections: o, conn: conn, state: http.StateNew}
	c.changed = sync.NewCond(&c.mu)
	o.mu.Lock()
	o.connections[conn] = c
	o.mu.Unlock()
	return context.WithValue(ctx, httpTransferConnectionKey{}, c)
}

func (o *httpTransferConnections) connState(conn net.Conn, state http.ConnState) {
	if query, ok := conn.(*httpTransferHookOwnerQuery); ok {
		query.owner = o
		return
	}
	o.mu.Lock()
	c := o.connections[conn]
	o.mu.Unlock()
	if c != nil {
		c.mu.Lock()
		c.state = state
		if state == http.StateClosed || state == http.StateHijacked {
			c.closed = true
		}
		l := c.current
		c.mu.Unlock()
		if l != nil && (state == http.StateIdle || state == http.StateClosed || state == http.StateHijacked) {
			c.endLease(l, state)
		}
		if state == http.StateClosed || state == http.StateHijacked {
			o.mu.Lock()
			delete(o.connections, conn)
			o.mu.Unlock()
		}
	}
	// Observers see fully drained and unregistered leases, never half-cleanup.
	if o.previousState != nil {
		o.previousState(conn, state)
	}
}

// Completion is a single product-observable lifecycle fact, not proof that a
// client received/consumed all bytes. Lease is its non-reusable attribution
// token. The runtime deliberately does not mutate response/failure counters.
type httpTransferCompletion struct {
	Lease    *httpTransferLease
	Code     string
	Reusable bool
}

type httpTransferLease struct {
	connection                    *httpTransferConnection
	owner                         *forward
	parent                        context.Context
	authority                     businessTransferAuthority
	cancel                        context.CancelFunc
	totalDeadline, uploadDeadline time.Time
	ready                         chan struct{}
	endDone                       chan struct{}
	completion                    chan httpTransferCompletion

	// All mutable fields below are protected by connection.mu.
	totalWatch, uploadWatch, requestWatch            *httpTransferWatch
	runtimeWatch, sessionWatch                       *httpTransferWatch
	requestActive, handlerCompleted, bodyEOF, ending bool
	reason                                           string
	operations                                       int
	abortJoinObserved                                func() // instance-local test observation; nil in production
}

type httpTransferWatch struct {
	stop func() bool
	done chan struct{}
	once sync.Once
}

func newHTTPTransferTimer(deadline time.Time, callback func()) *httpTransferWatch {
	w := &httpTransferWatch{done: make(chan struct{})}
	timer := time.AfterFunc(time.Until(deadline), func() { defer w.once.Do(func() { close(w.done) }); callback() })
	w.stop = timer.Stop
	return w
}

func newHTTPTransferContextWatch(ctx context.Context, callback func()) *httpTransferWatch {
	w := &httpTransferWatch{done: make(chan struct{})}
	w.stop = context.AfterFunc(ctx, func() { defer w.once.Do(func() { close(w.done) }); callback() })
	return w
}

func (w *httpTransferWatch) stopAndWait() {
	if w == nil {
		return
	}
	if w.stop() {
		w.once.Do(func() { close(w.done) })
	}
	<-w.done
}

func beginHTTPTransfer(_ http.ResponseWriter, r *http.Request, f *forward, p HTTPTransferPolicy) (*http.Request, *httpTransferLease, error) {
	if r == nil || f == nil || r.ProtoMajor != 1 || r.ProtoMinor > 1 || r.Method == http.MethodConnect ||
		len(r.Header.Values("Upgrade")) != 0 || connectionUpgrade(r.Header.Values("Connection")) {
		return nil, nil, fail("http_transfer_unavailable")
	}
	if err := validateHTTPTransfer(Spec{Kind: "http", HTTPTransfer: &p}); err != nil {
		return nil, nil, err
	}
	c, ok := r.Context().Value(httpTransferConnectionKey{}).(*httpTransferConnection)
	if !ok || c == nil || c.connections.server != r.Context().Value(http.ServerContextKey) || c.connections.hooksRejected || httpTransferHooksOwner(c.connections.server) != c.connections {
		return nil, nil, fail("http_transfer_unavailable")
	}
	authority, _ := r.Context().Value(businessTransferAuthorityKey{}).(businessTransferAuthority)
	ctx, cancel := context.WithCancel(r.Context())
	l := &httpTransferLease{connection: c, owner: f, parent: r.Context(), authority: authority, cancel: cancel, ready: make(chan struct{}), endDone: make(chan struct{}), completion: make(chan httpTransferCompletion, 1), requestActive: true, bodyEOF: r.Body == nil || r.Body == http.NoBody}
	c.mu.Lock()
	for c.current != nil && c.current.ending {
		c.changed.Wait()
	}
	if c.closed || c.state != http.StateActive || c.current != nil {
		c.mu.Unlock()
		cancel()
		return nil, nil, fail("http_transfer_unavailable")
	}
	now := time.Now()
	l.totalDeadline = now.Add(time.Duration(p.TotalSeconds) * time.Second)
	l.uploadDeadline = now.Add(time.Duration(p.UploadSeconds) * time.Second)
	c.current = l
	c.mu.Unlock()

	// Registration and connection locks are deliberately separate. ready gates
	// callbacks and Closed cleanup until registration/setup has fully finished.
	f.mu.Lock()
	stopped := f.closed
	if !stopped {
		if f.httpTransfers == nil {
			f.httpTransfers = make(map[*httpTransferLease]struct{})
		}
		f.httpTransfers[l] = struct{}{}
	}
	f.mu.Unlock()
	c.mu.Lock()
	var err error
	if stopped || c.closed || r.Context().Err() != nil || authority.revoked() {
		err = fail("http_transfer_unavailable")
	}
	if err == nil && !l.bodyEOF {
		err = c.conn.SetReadDeadline(l.uploadDeadline)
	}
	if err == nil {
		err = c.conn.SetWriteDeadline(l.totalDeadline)
	}
	if err == nil {
		l.totalWatch = newHTTPTransferTimer(l.totalDeadline, func() { l.Abort("http_transfer_total_timeout") })
		if !l.bodyEOF {
			l.uploadWatch = newHTTPTransferTimer(l.uploadDeadline, func() { l.abort("http_transfer_upload_timeout", true, false) })
		}
		l.requestWatch = newHTTPTransferContextWatch(r.Context(), func() { l.abort("http_transfer_request_canceled", false, true) })
		if authority.runtime != nil {
			l.runtimeWatch = newHTTPTransferContextWatch(authority.runtime, func() { l.Abort("http_transfer_aborted") })
		}
		if authority.session != nil {
			l.sessionWatch = newHTTPTransferContextWatch(authority.session, func() { l.Abort("http_transfer_aborted") })
		}
	}
	close(l.ready)
	c.mu.Unlock()
	if err != nil {
		l.Abort("http_transfer_unavailable")
		c.endLease(l, http.StateClosed)
		return nil, nil, fail("http_transfer_unavailable")
	}
	out := r.WithContext(context.WithValue(ctx, httpTransferLeaseKey{}, l))
	out.GetBody = nil
	if !l.bodyEOF {
		out.Body = &httpTransferBody{body: r.Body, lease: l}
	}
	return out, l, nil
}

func httpTransferLeaseFromContext(ctx context.Context) *httpTransferLease {
	l, _ := ctx.Value(httpTransferLeaseKey{}).(*httpTransferLease)
	return l
}

func (l *httpTransferLease) Completion() <-chan httpTransferCompletion { return l.completion }

func (l *httpTransferLease) UploadComplete() bool {
	l.connection.mu.Lock()
	defer l.connection.mu.Unlock()
	return l.bodyEOF
}

// completed only means the proxy returned normally. Request cancellation is
// handler-scoped; total/forward revocation remain live through final flush.
func (l *httpTransferLease) FinishHandler(completed bool) {
	<-l.ready
	c := l.connection
	c.mu.Lock()
	if c.current != l || l.ending || !l.requestActive {
		c.mu.Unlock()
		return
	}
	canceled := l.parent.Err() != nil
	l.requestActive = false
	l.handlerCompleted = completed
	requestWatch := l.requestWatch
	incomplete := !l.bodyEOF
	c.mu.Unlock()
	requestWatch.stopAndWait()
	if canceled {
		l.Abort("http_transfer_request_canceled")
	}
	if !completed {
		l.Abort("http_transfer_aborted")
	} else if incomplete {
		l.Abort("http_transfer_incomplete_upload")
	}
	l.cancel()
}

// Caller holds connection.mu. Socket deadlines and timer callbacks can wake
// independently: select the earliest expired, still-applicable budget, not the
// callback that happened to run first. Total wins coincident deadlines. Once a
// terminal reason is established, callers preserve it without re-arbitration.
func (l *httpTransferLease) expiredDeadlineReason(now time.Time) string {
	if !l.bodyEOF && l.uploadDeadline.Before(l.totalDeadline) && !now.Before(l.uploadDeadline) {
		return "http_transfer_upload_timeout"
	}
	if !now.Before(l.totalDeadline) {
		return "http_transfer_total_timeout"
	}
	return ""
}

// Only synchronous mutation callers join hard Close. Callbacks retain Abort's
// nonjoining early returns, so endLease can still drain those callbacks.
func (l *httpTransferLease) abortAndWait(code string) {
	l.Abort(code)
	c := l.connection
	c.mu.Lock()
	revoked, observed := l.reason != "", l.abortJoinObserved
	c.mu.Unlock()
	// An empty reason is a normally finishing/finished exact lease. In
	// particular, never close its possibly active keep-alive successor.
	if revoked {
		if observed != nil {
			observed()
		}
		c.abortSocket()
	}
}

func (l *httpTransferLease) Abort(code string) { l.abort(code, false, false) }

func (l *httpTransferLease) abort(code string, uploadOnly, requestOnly bool) {
	<-l.ready
	c := l.connection
	c.mu.Lock()
	if c.current != l || l.ending || l.reason != "" || uploadOnly && l.bodyEOF || requestOnly && !l.requestActive {
		c.mu.Unlock()
		return
	}
	if deadline := l.expiredDeadlineReason(time.Now()); deadline != "" {
		code = deadline
	} else if code == "" {
		code = "http_transfer_aborted"
	}
	l.reason = code
	c.closed = true
	l.operations++
	c.mu.Unlock()
	l.cancel()
	// Identity admission above and operations below are a single closing
	// barrier: no Idle/next request can pass while this Close is in flight.
	c.abortSocket()
	c.mu.Lock()
	l.operations--
	c.changed.Broadcast()
	c.mu.Unlock()
}

// A second tls.Conn.Close may return immediately while its first Close is
// still blocked writing close_notify. A hard abort must interrupt that write,
// too. NetConn is the public cancellation path; we neither wrap TLS nor infer
// completion from alerts or underlying I/O. Healthy closes remain Go-owned.
func (c *httpTransferConnection) abortSocket() {
	c.hardClose.Do(func() {
		if secure, ok := c.conn.(*tls.Conn); ok {
			secure.NetConn().Close()
			return
		}
		c.conn.Close()
	})
}

func (c *httpTransferConnection) endLease(l *httpTransferLease, state http.ConnState) {
	<-l.ready
	c.mu.Lock()
	if c.current != l {
		c.mu.Unlock()
		return
	}
	if l.ending {
		done := l.endDone
		c.mu.Unlock()
		<-done
		return
	}
	l.ending = true
	l.requestActive = false
	closeConn := false
	if l.reason == "" {
		// Timer scheduling is not the deadline. Idle may not defeat an already
		// elapsed budget simply by stopping a callback that has not run yet.
		if deadline := l.expiredDeadlineReason(time.Now()); deadline != "" {
			l.reason = deadline
		} else if l.authority.revoked() || state == http.StateHijacked || !l.handlerCompleted {
			l.reason = "http_transfer_aborted"
		} else if !l.bodyEOF {
			l.reason = "http_transfer_incomplete_upload"
		}
		closeConn = l.reason != "" && state != http.StateClosed
	}
	if l.reason != "" || state != http.StateIdle {
		c.closed = true
	}
	total, upload, request := l.totalWatch, l.uploadWatch, l.requestWatch
	runtime, session := l.runtimeWatch, l.sessionWatch
	c.mu.Unlock()
	if closeConn {
		l.cancel()
		c.abortSocket()
	}
	total.stopAndWait()
	upload.stopAndWait()
	request.stopAndWait()
	runtime.stopAndWait()
	session.stopAndWait()
	l.cancel()
	c.mu.Lock()
	for l.operations != 0 {
		c.changed.Wait()
	}
	c.mu.Unlock()
	l.owner.mu.Lock()
	delete(l.owner.httpTransfers, l)
	l.owner.mu.Unlock()
	c.mu.Lock()
	event := httpTransferCompletion{Lease: l, Code: l.reason, Reusable: state == http.StateIdle && l.reason == ""}
	if event.Code == "" && !event.Reusable {
		event.Code = "http_transfer_completion_unverified"
	}
	l.totalWatch, l.uploadWatch, l.requestWatch = nil, nil, nil
	l.runtimeWatch, l.sessionWatch = nil, nil
	c.current = nil
	l.completion <- event
	close(l.completion)
	close(l.endDone)
	c.changed.Broadcast()
	c.mu.Unlock()
}

// Caller owns f.mu; invalidation captures the exact generation's leases along
// with its ordinary cancellations, never a later request admitted after unlock.
func (f *forward) httpTransferSnapshotLocked() []*httpTransferLease {
	leases := make([]*httpTransferLease, 0, len(f.httpTransfers))
	for l := range f.httpTransfers {
		leases = append(leases, l)
	}
	return leases
}

func (f *forward) abortHTTPTransfers(code string, snapshot ...[]*httpTransferLease) {
	var leases []*httpTransferLease
	if len(snapshot) != 0 {
		leases = snapshot[0]
	} else {
		f.mu.Lock()
		leases = f.httpTransferSnapshotLocked()
		f.mu.Unlock()
	}
	for _, l := range leases {
		l.Abort(code)
	}
}

type httpTransferBody struct {
	body  io.ReadCloser
	lease *httpTransferLease
}

func (b *httpTransferBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if err == io.EOF {
		if deadlineErr := b.lease.observeEOF(); deadlineErr != nil {
			return n, deadlineErr
		}
	}
	return n, err
}
func (b *httpTransferBody) Close() error { return b.body.Close() }

func (l *httpTransferLease) observeEOF() error {
	c := l.connection
	c.mu.Lock()
	if c.current != l || l.ending || l.reason != "" {
		code := l.reason
		c.mu.Unlock()
		if code == "" {
			return context.Canceled
		}
		return fail(code)
	}
	if l.bodyEOF {
		c.mu.Unlock()
		return nil
	}
	if deadline := l.expiredDeadlineReason(time.Now()); deadline != "" {
		c.mu.Unlock()
		l.Abort(deadline)
		return fail(deadline)
	}
	l.bodyEOF = true
	upload := l.uploadWatch
	c.mu.Unlock()
	upload.stopAndWait()
	return nil
}

// Cancel old before calling this. Snapshot only its immutable authority identity;
// late registrations must fail beginHTTPTransfer's canceled-authority check.
// Never hold the registration lock while waiting for setup or actual Close.
func (f *forward) revokeBusinessHTTPTransfers(old context.Context) {
	f.mu.Lock()
	leases := make([]*httpTransferLease, 0, len(f.httpTransfers))
	for l := range f.httpTransfers {
		if l.authority.runtime == old {
			leases = append(leases, l)
		}
	}
	f.mu.Unlock()
	for _, l := range leases {
		l.abortAndWait("http_transfer_aborted")
	}
}

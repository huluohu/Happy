package core

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Forwarders have bounded concurrency and lifetime. No subprocess or privileged socket.
type forward struct {
	webdav                 *webdavRuntime
	waf                    atomic.Pointer[wafRuntime]
	grpc                   *grpcRuntime
	businessAuth           atomic.Pointer[businessAuthRuntime]
	backendPool            *backendPoolRuntime
	backendDNSFence        *backendDNSFence
	backendDNS             *backendDNSRuntime
	accessLogs             *accessLogStore
	shared                 *sharedHTTPListener
	httpCancels            map[context.Context]context.CancelFunc
	httpTransfers          map[*httpTransferLease]struct{}
	httpStats              HTTPDiagnostic
	forwardStats           *forwardingObservation
	tcpDial                func(context.Context, string, string) (net.Conn, error)
	tcpDialCtx             context.Context
	stopTCPDial            context.CancelFunc
	httpDiagnosticTransfer *httpTransferDiagnostic
	udp                    *udpRelay
	revision               uint64
	tunnels                map[*websocketTunnel]bool
	spec                   Spec
	l                      net.Listener
	mu                     sync.Mutex
	target                 string
	closed                 bool
	conns                  map[net.Conn]bool
	kind                   string
	server                 *http.Server
	transport              *http.Transport
	transferTransport      *http.Transport
}

func newForward(s Spec, global chan struct{}, siteBases ...string) (*forward, error) {
	if s.Kind == "webdav" {
		return nil, fail("webdav_requires_gateway")
	}
	if s.Kind == "grpc" {
		rt, e := newGRPCRuntime(s, global)
		if e != nil {
			return nil, e
		}
		return &forward{grpc: rt, spec: copySpec(s), kind: "grpc", server: rt.server}, nil
	}
	s = copySpec(s)
	if s.Kind == "udp" {
		u, e := newUDPRelay(s, global)
		if e != nil {
			return nil, e
		}
		return &forward{spec: s, kind: "udp", udp: u}, nil
	}
	network := "tcp4"
	if isPortForward(s) {
		var err error
		network, err = forwardingSocketNetwork("tcp", s.Listen)
		if err != nil {
			return nil, err
		}
	}
	l, e := net.Listen(network, s.Listen)
	if e != nil {
		return nil, e
	}
	return newForwardOnListener(s, global, l, siteBases...)
}

// newForwardOnListener takes ownership of the socket, including on error.
// Normal forwarding reserves it in newForward; wire fixtures may reserve it
// atomically on port zero and supply the assigned address in their spec.
func newForwardOnListener(s Spec, global chan struct{}, l net.Listener, siteBases ...string) (*forward, error) {
	localLimit := 64
	if serviceKind(s) == "tcp" {
		localLimit = tcpLimit(s)
	}
	f := &forward{tunnels: map[*websocketTunnel]bool{}, spec: s, l: &cappedListener{Listener: l, allow: sourceAdmission(s), local: make(chan struct{}, localLimit), global: global}, target: s.Target, kind: serviceKind(s), conns: map[net.Conn]bool{}}
	if f.kind == "tcp" {
		f.forwardStats = newForwardingObservation("tcp")
		f.tcpDial = (&net.Dialer{Timeout: time.Second}).DialContext
		f.tcpDialCtx, f.stopTCPDial = context.WithCancel(context.Background())
		f.l.(*cappedListener).reject = f.forwardingReject
	}
	if f.kind == "static" {
		if len(siteBases) != 1 {
			l.Close()
			return nil, fail("site_unavailable")
		}
		snapshot, err := loadSite(siteBases[0], s.Site)
		if err != nil {
			l.Close()
			return nil, err
		}
		if snapshot.digest != s.SiteDigest {
			l.Close()
			return nil, fail("site_changed")
		}
		if e := validateStaticPolicySnapshot(snapshot, s.StaticPolicy); e != nil {
			l.Close()
			return nil, e
		}
		f.server = f.staticHTTPServer(snapshot)
	}
	if f.kind == "http" {
		var e error
		f.server, e = f.httpServer()
		if e != nil {
			l.Close()
			return nil, e
		}
	}
	if f.server != nil {
		configureHTTPTransferConnections(f.server)
	}
	return f, nil
}
func (f *forward) setSpec(s Spec) {
	if f.grpc != nil {
		// Live authority is immutable. Any missed management gate fails closed.
		if digest(f.grpc.spec) != digest(s) {
			f.grpc.closeAndWait()
		}
		return
	}
	s = copySpec(s)
	f.mu.Lock()
	if f.kind == "tcp" && digest(f.spec) != digest(s) {
		f.forwardStats = newForwardingObservation("tcp")
	}
	changed := f.target != s.Target || f.spec.WebSocket != s.WebSocket || f.spec.WebSocketMaxSeconds != s.WebSocketMaxSeconds
	f.target = s.Target
	f.spec = s
	var sessions []*websocketTunnel
	if changed {
		f.revision++
		for t := range f.tunnels {
			sessions = append(sessions, t)
		}
	}
	f.mu.Unlock()
	for _, t := range sessions {
		t.Close()
	}
	if changed {
		if f.transport != nil {
			f.transport.CloseIdleConnections()
		}
		if f.transferTransport != nil {
			f.transferTransport.CloseIdleConnections()
		}
	}
}

func (f *forward) address() string {
	if f.grpc != nil {
		return f.grpc.address()
	}
	if f.udp != nil {
		return f.udp.conn.LocalAddr().String()
	}
	return f.l.Addr().String()
}
func (f *forward) start() {
	if f.grpc != nil {
		f.grpc.start()
		return
	}
	if f.backendPool != nil {
		f.backendPool.start()
	}
	if f.backendDNS != nil {
		f.backendDNS.start()
	}
	if f.shared != nil {
		return
	}
	if f.udp != nil {
		f.udp.start()
		return
	}
	if f.kind == "http" || f.kind == "static" {
		go f.server.Serve(f.l)
		return
	}
	go func() {
		for {
			c, e := f.l.Accept()
			if e != nil {
				f.failTCPListener()
				return
			}
			go f.pipe(c)
		}
	}()
}
func (f *forward) pipe(c net.Conn) {
	defer c.Close()
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.conns[c] = true
	target := f.target
	idle := tcpIdle(f.spec)
	diagnostic := f.forwardStats
	diagnostic.update("traffic_observed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.TCP.Accepted, 1); forwardingAdd(&v.TCP.Active, 1) })
	f.mu.Unlock()
	defer diagnostic.release()
	defer func() { f.mu.Lock(); delete(f.conns, c); f.mu.Unlock() }()
	network, e := forwardingSocketNetwork("tcp", target)
	if e != nil {
		diagnostic.update("dial_failed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.TCP.DialFailures, 1) })
		return
	}
	u, e := f.tcpDial(f.tcpDialCtx, network, target)
	if e != nil {
		diagnostic.update("dial_failed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.TCP.DialFailures, 1) })
		return
	}
	defer u.Close()
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.conns[u] = true
	diagnostic.update("traffic_observed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.TCP.Connected, 1) })
	f.mu.Unlock()
	defer func() { f.mu.Lock(); delete(f.conns, u); f.mu.Unlock() }()
	activity, e := newTCPIdleActivity(c, u, idle)
	if e != nil {
		diagnostic.tcpCopyFinished(e)
		return
	}
	clientIO := tcpIdleIO{tcpObservedConn{c, diagnostic, false}, activity}
	targetIO := tcpIdleIO{tcpObservedConn{u, diagnostic, true}, activity}
	done := make(chan struct{})
	go func() {
		_, err := io.Copy(targetIO, clientIO)
		diagnostic.tcpCopyFinished(err)
		if x, ok := u.(*net.TCPConn); ok {
			x.CloseWrite()
		}
		close(done)
	}()
	_, err := io.Copy(clientIO, targetIO)
	diagnostic.tcpCopyFinished(err)
	if x, ok := c.(interface{ CloseWrite() error }); ok {
		x.CloseWrite()
	}
	<-done
}
func (f *forward) failTCPListener() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return // A deliberate owner stop closes the accept loop too.
	}
	// Release the address before advertising failure, then freeze its
	// diagnostic so finishing streams cannot overwrite the terminal reason.
	_ = f.l.Close()
	f.closed = true
	f.forwardStats.stopWithCode("listener_failed")
	f.mu.Unlock()
	f.close()
}

func (f *forward) close() {
	if old := f.waf.Swap(wafDenyRuntime); old != nil && old.engine != nil {
		_ = old.engine.Close()
	}
	if f.webdav != nil {
		f.webdav.close()
	}
	if f.grpc != nil {
		f.grpc.closeAndWait()
		return
	}
	f.businessAuth.Load().close()
	if f.udp != nil {
		f.udp.close()
		return
	}
	f.mu.Lock()
	f.closed = true
	if f.stopTCPDial != nil {
		f.stopTCPDial()
	}
	f.forwardStats.stop()
	cancels := make([]context.CancelFunc, 0, len(f.httpCancels))
	for _, cancel := range f.httpCancels {
		cancels = append(cancels, cancel)
	}
	sessions := make([]*websocketTunnel, 0, len(f.tunnels))
	for t := range f.tunnels {
		sessions = append(sessions, t)
	}
	connections := make([]net.Conn, 0, len(f.conns))
	for c := range f.conns {
		connections = append(connections, c)
	}
	f.mu.Unlock()
	f.abortHTTPTransfers("http_transfer_aborted")
	if f.backendPool != nil {
		f.backendPool.close()
	}
	if f.backendDNS != nil {
		// A transport close at an expired/failed lease cannot erase its service
		// fence before the asynchronous DNS worker publishes the denial.
		if f.backendDNSFence != nil {
			d := f.backendDNS.diagnostic()
			if d.Code != "backend_dns_checked" && d.Code != "backend_dns_pending" {
				f.backendDNSFence.block(d)
			}
		}
		f.backendDNS.close()
	}
	for _, cancel := range cancels {
		cancel()
	}
	for _, t := range sessions {
		t.Close()
	}
	f.l.Close()
	if f.server != nil {
		f.server.Close()
	}
	if f.transport != nil {
		f.transport.CloseIdleConnections()
	}
	if f.transferTransport != nil {
		f.transferTransport.CloseIdleConnections()
	}
	for _, c := range connections {
		c.Close()
	}
}

func (f *forward) healthy() bool {
	if f.webdav != nil && !f.webdav.healthy() {
		return false
	}
	if rt := f.waf.Load(); rt != nil && rt.engine == nil {
		return false
	}
	if f.grpc != nil {
		return f.grpc.healthy()
	}
	if f.udp != nil {
		return f.udp.healthy()
	}
	f.mu.Lock()
	open := !f.closed
	f.mu.Unlock()
	return open && (f.backendPool == nil || !f.backendPool.revoked.Load() && f.backendPool.ctx.Err() == nil) && (f.shared == nil || f.shared.healthy()) && (f.backendDNS == nil || f.backendDNS.healthy())
}

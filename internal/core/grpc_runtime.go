package core

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// grpcRuntime has no Gateway backpointer. Its closed gate protects every Add
// and resource registration, so callers may join it while holding Gateway.mu.
type grpcRuntime struct {
	mu              sync.Mutex
	spec            Spec
	frontend        *frontendTLSRuntime
	stopMonitor     chan struct{}
	listener        net.Listener
	server          *http.Server
	transport       *http.Transport
	serviceRoutes   map[string]grpcRouteUpstream
	clientSources   []netip.Prefix
	global          chan struct{}
	fronts          map[*grpcFrontConn]struct{}
	calls           map[*grpcCall]struct{}
	closed, started bool
	failed          error
	serveDone       chan struct{}
	wg              sync.WaitGroup
	closeOnce       sync.Once
	closeDone       chan struct{}
	healthProbe     atomic.Bool
}

func grpcH2Config(connection int) *http.HTTP2Config {
	return &http.HTTP2Config{MaxConcurrentStreams: 16, MaxReadFrameSize: 16384, MaxDecoderHeaderTableSize: 4096, MaxEncoderHeaderTableSize: 4096, MaxReceiveBufferPerStream: 65536, MaxReceiveBufferPerConnection: connection}
}
func newGRPCRuntime(s Spec, global chan struct{}, frontends ...*frontendTLSRuntime) (*grpcRuntime, error) {
	if e := validateGRPCSpec(s); e != nil {
		return nil, e
	}
	var frontend *frontendTLSRuntime
	if len(frontends) > 1 {
		return nil, fail("frontend_tls_invalid")
	}
	if len(frontends) == 1 {
		frontend = frontends[0]
	}
	if isGRPCFrontendTLS(s) {
		if frontend == nil || frontend.policy.Listen != s.Listen || !frontend.live(time.Now()) {
			return nil, fail("frontend_tls_locked")
		}
	} else if frontend != nil {
		return nil, fail("frontend_tls_protocol_conflict")
	}
	s = copySpec(s)
	tr, err := newGRPCUpstreamTransport(s.GRPC.ServerName, s.GRPC.RootPEM)
	if err != nil {
		return nil, err
	}
	routes := make(map[string]grpcRouteUpstream, len(s.GRPC.ServiceRoutes))
	for _, route := range s.GRPC.ServiceRoutes {
		transport, err := newGRPCUpstreamTransport(route.ServerName, route.RootPEM)
		if err != nil {
			return nil, err
		}
		routes[route.Service] = grpcRouteUpstream{route.Target, route.ServerName, transport}
	}
	l, e := net.Listen("tcp", s.Listen)
	if e != nil {
		return nil, e
	}
	rt := &grpcRuntime{spec: s, frontend: frontend, stopMonitor: make(chan struct{}), listener: l, transport: tr, serviceRoutes: routes, global: global, fronts: make(map[*grpcFrontConn]struct{}), calls: make(map[*grpcCall]struct{}), serveDone: make(chan struct{}), closeDone: make(chan struct{})}
	for _, source := range s.GRPC.FrontendSourceCIDRs {
		rt.clientSources = append(rt.clientSources, grpcPrivatePrefix(source))
	}
	p := new(http.Protocols)
	if frontend != nil {
		p.SetHTTP2(true)
	} else {
		p.SetUnencryptedHTTP2(true)
	}
	rt.server = &http.Server{Protocols: p, HTTP2: grpcH2Config(1048576), MaxHeaderBytes: 8192 - 320, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, Handler: http.HandlerFunc(rt.serveHTTP)}
	if frontend != nil {
		host := grpcFrontendHost(s)
		rt.server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}, SessionTicketsDisabled: true, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != host || !frontend.live(time.Now()) {
				return nil, fail("frontend_tls_hostname_mismatch")
			}
			return frontend.certificate(hello)
		}, VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != "h2" || cs.ServerName != host {
				return errGRPCProtocol
			}
			return nil
		}}
	}
	return rt, nil
}

type grpcRouteUpstream struct {
	target, serverName string
	transport          *http.Transport
}

func (rt *grpcRuntime) upstream(service string) (grpcRouteUpstream, bool) {
	primary := rt.spec.GRPC.PrimaryService
	if primary == "" || service == primary {
		return grpcRouteUpstream{rt.spec.Target, rt.spec.GRPC.ServerName, rt.transport}, true
	}
	route, allowed := rt.serviceRoutes[service]
	return route, allowed
}

func newGRPCUpstreamTransport(serverName, rootPEM string) (*http.Transport, error) {
	var roots *x509.CertPool
	if rootPEM != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(rootPEM)) {
			return nil, fail("grpc_policy_invalid")
		}
	}
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return &http.Transport{Protocols: p, Proxy: nil, DisableCompression: true, HTTP2: grpcH2Config(1048576 - 65535), MaxResponseHeaderBytes: 8192 - 320, TLSHandshakeTimeout: 5 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: serverName, NextProtos: []string{"h2"}, VerifyConnection: func(cs tls.ConnectionState) error {
		if cs.NegotiatedProtocol != "h2" {
			return errGRPCProtocol
		}
		return nil
	}}}, nil
}

func (rt *grpcRuntime) address() string { return rt.listener.Addr().String() }
func (rt *grpcRuntime) healthy() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return !rt.closed && rt.failed == nil && (rt.frontend == nil || rt.frontend.live(time.Now()))
}
func (rt *grpcRuntime) start() {
	rt.mu.Lock()
	if rt.started || rt.closed {
		rt.mu.Unlock()
		return
	}
	rt.started = true
	if rt.frontend != nil {
		rt.wg.Add(1)
	}
	rt.mu.Unlock()
	if rt.frontend != nil {
		go rt.monitorFrontendTLS()
	}
	go func() {
		defer close(rt.serveDone)
		var e error
		if rt.frontend != nil {
			e = rt.server.ServeTLS(grpcListener{rt}, "", "")
		} else {
			e = rt.server.Serve(grpcListener{rt})
		}
		rt.mu.Lock()
		if !rt.closed {
			rt.failed = e
		}
		rt.mu.Unlock()
		rt.shutdown()
	}()
}

// shutdown never waits for Serve (it is also called by Serve itself).
func (rt *grpcRuntime) shutdown() {
	rt.mu.Lock()
	if !rt.closed {
		close(rt.stopMonitor)
	}
	rt.closed = true
	cs := make([]*grpcCall, 0, len(rt.calls))
	for c := range rt.calls {
		cs = append(cs, c)
	}
	fs := make([]*grpcFrontConn, 0, len(rt.fronts))
	for c := range rt.fronts {
		fs = append(fs, c)
	}
	rt.mu.Unlock()
	rt.listener.Close()
	for _, c := range cs {
		c.cancel()
	}
	for _, c := range fs {
		c.Close()
	}
	rt.server.Close()
}
func (rt *grpcRuntime) closeAndWait() {
	rt.closeOnce.Do(func() {
		rt.shutdown()
		rt.mu.Lock()
		started := rt.started
		rt.mu.Unlock()
		if started {
			<-rt.serveDone
		}
		rt.wg.Wait()
		close(rt.closeDone)
	})
	<-rt.closeDone
}
func (rt *grpcRuntime) beginCall(c *grpcCall) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.closed || len(rt.calls) >= rt.spec.GRPC.MaxConcurrentRPCs {
		return false
	}
	select {
	case rt.global <- struct{}{}:
	default:
		return false
	}
	rt.calls[c] = struct{}{}
	rt.wg.Add(1)
	return true
}
func (rt *grpcRuntime) endCall(c *grpcCall) {
	rt.mu.Lock()
	delete(rt.calls, c)
	<-rt.global
	rt.mu.Unlock()
	rt.wg.Done()
}

func grpcClientAllowed(sources []netip.Prefix, candidate net.Addr) bool {
	if len(sources) == 0 {
		return true // Exact legacy IPv4 loopback listener, checked at startup.
	}
	address, ok := candidate.(*net.TCPAddr)
	if !ok || address == nil || address.Zone != "" {
		return false
	}
	peer := address.AddrPort().Addr().Unmap()
	for _, source := range sources {
		if source.Contains(peer) {
			return true
		}
	}
	return false
}

type grpcListener struct{ rt *grpcRuntime }

func (l grpcListener) Addr() net.Addr { return l.rt.listener.Addr() }
func (l grpcListener) Close() error   { return l.rt.listener.Close() }
func (l grpcListener) Accept() (net.Conn, error) {
	for {
		c, e := l.rt.listener.Accept()
		if e != nil {
			return nil, e
		}
		rt := l.rt
		if !grpcClientAllowed(rt.clientSources, c.RemoteAddr()) {
			c.Close()
			continue
		}
		rt.mu.Lock()
		ok := !rt.closed && len(rt.fronts) < 8
		if ok {
			select {
			case rt.global <- struct{}{}:
			default:
				ok = false
			}
		}
		if ok {
			fc := &grpcFrontConn{Conn: c, rt: rt}
			rt.fronts[fc] = struct{}{}
			rt.mu.Unlock()
			return fc, nil
		}
		rt.mu.Unlock()
		c.Close()
	}
}

type grpcFrontConn struct {
	net.Conn
	rt   *grpcRuntime
	once sync.Once
	err  error
}

func (c *grpcFrontConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.rt.mu.Lock()
		delete(c.rt.fronts, c)
		<-c.rt.global
		c.rt.mu.Unlock()
	})
	return c.err
}

// Provider revocation/expiry owns the whole dedicated TLS listener, including
// established calls. No callback needs Gateway.mu, so closeAndWait is safe there.
func (rt *grpcRuntime) monitorFrontendTLS() {
	defer rt.wg.Done()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-rt.stopMonitor:
			return
		case <-tick.C:
			if !rt.frontend.live(time.Now()) {
				rt.shutdown()
				return
			}
		}
	}
}

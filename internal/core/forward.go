package core

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// Forwarders have bounded concurrency and lifetime. No subprocess or privileged socket.
type forward struct {
	backendPool     *backendPoolRuntime
	backendDNSFence *backendDNSFence
	backendDNS      *backendDNSRuntime
	accessLogs      *accessLogStore
	shared          *sharedHTTPListener
	httpCancels     map[context.Context]context.CancelFunc
	httpStats       HTTPDiagnostic
	udp             *udpRelay
	revision        uint64
	tunnels         map[*websocketTunnel]bool
	spec            Spec
	l               net.Listener
	mu              sync.Mutex
	target          string
	closed          bool
	conns           map[net.Conn]bool
	kind            string
	server          *http.Server
	transport       *http.Transport
}

func newForward(s Spec, global chan struct{}, siteBases ...string) (*forward, error) {
	s = copySpec(s)
	if s.Kind == "udp" {
		u, e := newUDPRelay(s, global)
		if e != nil {
			return nil, e
		}
		return &forward{spec: s, kind: "udp", udp: u}, nil
	}
	l, e := net.Listen("tcp4", s.Listen)
	if e != nil {
		return nil, e
	}
	f := &forward{tunnels: map[*websocketTunnel]bool{}, spec: s, l: &cappedListener{Listener: l, allow: sourceAdmission(s), local: make(chan struct{}, 64), global: global}, target: s.Target, kind: serviceKind(s), conns: map[net.Conn]bool{}}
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
		f.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { snapshot.serveHTTP(w, r, s.Listen) }), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	}
	if f.kind == "http" {
		f.server, e = f.httpServer()
		if e != nil {
			l.Close()
			return nil, e
		}
	}
	return f, nil
}
func (f *forward) setSpec(s Spec) {
	s = copySpec(s)
	f.mu.Lock()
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
	if changed && f.transport != nil {
		f.transport.CloseIdleConnections()
	}
}

func (f *forward) address() string {
	if f.udp != nil {
		return f.udp.conn.LocalAddr().String()
	}
	return f.l.Addr().String()
}
func (f *forward) start() {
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
	f.mu.Unlock()
	defer func() { f.mu.Lock(); delete(f.conns, c); f.mu.Unlock() }()
	u, e := net.DialTimeout("tcp4", target, time.Second)
	if e != nil {
		return
	}
	defer u.Close()
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.conns[u] = true
	f.mu.Unlock()
	defer func() { f.mu.Lock(); delete(f.conns, u); f.mu.Unlock() }()
	c.SetDeadline(time.Now().Add(time.Minute))
	u.SetDeadline(time.Now().Add(time.Minute))
	done := make(chan struct{})
	go func() {
		io.Copy(u, c)
		if x, ok := u.(*net.TCPConn); ok {
			x.CloseWrite()
		}
		close(done)
	}()
	io.Copy(c, u)
	if x, ok := c.(interface{ CloseWrite() error }); ok {
		x.CloseWrite()
	}
	<-done
}
func (f *forward) close() {
	if f.udp != nil {
		f.udp.close()
		return
	}
	f.mu.Lock()
	f.closed = true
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
	for _, c := range connections {
		c.Close()
	}
}

func (f *forward) healthy() bool {
	if f.udp != nil {
		return f.udp.healthy()
	}
	f.mu.Lock()
	open := !f.closed
	f.mu.Unlock()
	return open && (f.backendPool == nil || !f.backendPool.revoked.Load() && f.backendPool.ctx.Err() == nil) && (f.shared == nil || f.shared.healthy()) && (f.backendDNS == nil || f.backendDNS.healthy())
}

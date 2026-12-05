package dlnaservice

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/net/ipv4"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const contentDirectory = "urn:schemas-upnp-org:service:ContentDirectory:1"
const connectionManager = "urn:schemas-upnp-org:service:ConnectionManager:1"
const mediaServer = "urn:schemas-upnp-org:device:MediaServer:1"

type Service struct {
	groupUDP               *net.UDPConn
	packetUDP, packetGroup *ipv4.PacketConn
	ssdpPending            chan struct{}
	ssdpBudgetMu           sync.Mutex
	ssdpWindow             time.Time
	ssdpRequests           int

	cfg            Config
	idx            *index
	provider       ResourceProvider
	ctx            context.Context
	cancel         context.CancelFunc
	listener       net.Listener
	http           *http.Server
	address        string
	udp            *net.UDPConn
	ssdpAddress    string
	eventsMu       sync.Mutex
	subscriptions  map[string]subscription
	eventSlots     chan struct{}
	eventClient    *http.Client
	eventTransport *http.Transport
	sem            chan struct{}
	mu             sync.Mutex
	stopping       bool
	handlers       sync.WaitGroup
	workers        sync.WaitGroup
	once           sync.Once
	done           chan struct{}
}

func loopbackAddress(s string) (netip.AddrPort, error) {
	a, e := netip.ParseAddrPort(s)
	if e != nil || !a.Addr().Is4() || !a.Addr().IsLoopback() {
		return a, errors.New("dlna_loopback_only")
	}
	return a, nil
}

// Start opens only explicitly configured local listeners. Resource bytes are
// streamed from the approved provider, never loaded into memory by this service.
func Start(ctx context.Context, c Config, p ResourceProvider) (*Service, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("dlna_context_unavailable")
	}
	if !uuidPattern.MatchString(c.DeviceID) || !textOK(c.FriendlyName, 128) {
		return nil, errors.New("dlna_invalid_device")
	}
	var e error
	c, e = normalizeConfig(c)
	if e != nil {
		return nil, e
	}
	if c.Network != nil {
		fingerprint, e := NetworkDigest(c)
		if e != nil || fingerprint != c.ApprovedNetworkDigest {
			return nil, errors.New("dlna_network_approval_required")
		}
		if e = ValidateNetwork(c); e != nil {
			return nil, e
		}
	}
	idx, e := loadSnapshot(ctx, c, p)
	if e != nil {
		return nil, e
	}
	l, e := net.Listen("tcp4", c.HTTPListen)
	if e != nil {
		return nil, e
	}
	address := "http://" + l.Addr().String()
	if c.AdvertiseURL != "" {
		u, e := url.Parse(c.AdvertiseURL)
		if e != nil || u.Scheme != "http" || u.Host != l.Addr().String() || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			l.Close()
			return nil, errors.New("dlna_invalid_advertise_url")
		}
		address = c.AdvertiseURL
	}
	sc, cancel := context.WithCancel(ctx)
	s := &Service{cfg: c, idx: idx, provider: p, ctx: sc, cancel: cancel, listener: l, address: address, sem: make(chan struct{}, c.Limits.MaxConcurrent), done: make(chan struct{})}
	s.subscriptions = map[string]subscription{}
	s.eventSlots = make(chan struct{}, 4)
	s.eventTransport = &http.Transport{Proxy: nil, DialContext: s.dialEvent, MaxIdleConns: 4, MaxIdleConnsPerHost: 2, MaxConnsPerHost: 2, IdleConnTimeout: 5 * time.Second, ResponseHeaderTimeout: 2 * time.Second}
	s.eventClient = &http.Client{Transport: s.eventTransport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	s.http = &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: c.Limits.RequestTimeout, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return sc }}
	if e = s.startSSDP(); e != nil {
		cancel()
		l.Close()
		return nil, e
	}
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		_ = s.http.Serve(&boundedListener{Listener: l, slots: make(chan struct{}, c.Limits.MaxConcurrent*2)})
	}()
	if c.Network != nil {
		s.workers.Add(1)
		go s.watchNetwork()
	}
	go func() { <-sc.Done(); s.beginClose() }()
	return s, nil
}
func (s *Service) Address() string     { return s.address }
func (s *Service) SSDPAddress() string { return s.ssdpAddress }
func (s *Service) beginClose() {
	s.once.Do(func() {
		go func() {
			s.mu.Lock()
			s.stopping = true
			s.mu.Unlock()
			s.cancel()
			if s.udp != nil {
				_ = s.udp.SetReadDeadline(time.Now())
			}
			if s.groupUDP != nil {
				_ = s.groupUDP.SetReadDeadline(time.Now())
			}
			_ = s.http.Close()
			s.handlers.Wait()
			s.workers.Wait()
			if s.udp != nil {
				s.notify("ssdp:byebye")
				_ = s.udp.Close()
				if s.groupUDP != nil {
					_ = s.groupUDP.Close()
				}
			}
			s.eventTransport.CloseIdleConnections()
			s.eventsMu.Lock()
			s.subscriptions = nil
			s.eventsMu.Unlock()
			close(s.done)
		}()
	})
}

// Close cancels active readers and closes HTTP/UDP sockets. On deadline it returns
// the context error; cleanup continues and a subsequent Close can await it.
func (s *Service) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("dlna_context_unavailable")
	}
	s.beginClose()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Service) allowed(addr netip.Addr) bool {
	for _, p := range s.cfg.AllowedClients {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		http.Error(w, "stopped", 503)
		return
	}
	s.handlers.Add(1)
	s.mu.Unlock()
	defer s.handlers.Done()
	if !s.networkOK() {
		http.Error(w, "network approval revoked", 503)
		return
	}
	a, e := netip.ParseAddrPort(r.RemoteAddr)
	if e != nil || !s.allowed(a.Addr().Unmap()) {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.Host != s.listener.Addr().String() || r.URL.RawQuery != "" || r.URL.RawPath != "" || strings.Contains(r.URL.Path, "%") {
		http.Error(w, "invalid request", 400)
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		http.Error(w, "busy", 503)
		return
	}
	budget := s.cfg.Limits.RequestTimeout
	if !strings.HasPrefix(r.URL.Path, "/media/") && budget > 10*time.Second {
		budget = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	r = r.WithContext(ctx)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.cfg.Limits.RequestTimeout))
	w.Header().Set("Server", "Happy/1.0 UPnP/1.0 HappyMedia/1.0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.URL.Path == "/description.xml":
		s.serveXML(w, r, s.description())
	case r.URL.Path == "/upnp/content.xml":
		s.serveXML(w, r, scpd(false))
	case r.URL.Path == "/upnp/connection.xml":
		s.serveXML(w, r, scpd(true))
	case r.URL.Path == "/upnp/control/content":
		s.control(w, r, false)
	case r.URL.Path == "/upnp/control/connection":
		s.control(w, r, true)
	case r.URL.Path == "/upnp/event/content" || r.URL.Path == "/upnp/event/connection":
		s.events(w, r)
	case strings.HasPrefix(r.URL.Path, "/media/"):
		s.serveMedia(w, r, strings.TrimPrefix(r.URL.Path, "/media/"))
	default:
		http.NotFound(w, r)
	}
}
func (s *Service) serveXML(w http.ResponseWriter, r *http.Request, body string) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method", 405)
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method == "GET" {
		_, _ = io.WriteString(w, body)
	}
}
func (s *Service) serveMedia(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method", 405)
		return
	}
	res, ok := s.idx.byID[id]
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r = r.WithContext(ctx)
	idle := time.AfterFunc(s.cfg.Limits.IdleTimeout, cancel)
	defer idle.Stop()
	progress := func() { idle.Reset(s.cfg.Limits.IdleTimeout) }
	stream, e := s.provider.Open(r.Context(), res.ID, res.Version)
	if e != nil || stream == nil {
		if stream != nil {
			stream.Close()
		}
		http.Error(w, "approved media unavailable", 503)
		return
	}
	var once sync.Once
	closeStream := func() { once.Do(func() { _ = stream.Close() }) }
	stop := context.AfterFunc(r.Context(), closeStream)
	defer func() { stop(); closeStream() }()
	size, e := stream.Seek(0, io.SeekEnd)
	if e != nil || size != res.Size {
		http.Error(w, "approved media changed", 503)
		return
	}
	if _, e = stream.Seek(0, io.SeekStart); e != nil {
		http.Error(w, "approved media unavailable", 503)
		return
	}
	if r.Header.Get("getcontentFeatures.dlna.org") != "" && r.Header.Get("getcontentFeatures.dlna.org") != "1" {
		http.Error(w, "invalid content features", 400)
		return
	}
	mode := r.Header.Get("transferMode.dlna.org")
	if mode != "" && mode != "Streaming" && mode != "Interactive" && mode != "Background" {
		http.Error(w, "unsupported transfer mode", 406)
		return
	}
	w.Header().Set("Content-Type", res.MIME)
	w.Header().Set("ETag", `"`+res.ETag+`"`)
	w.Header().Set("contentFeatures.dlna.org", "DLNA.ORG_OP=01;DLNA.ORG_CI=0")
	if mode != "" {
		w.Header().Set("transferMode.dlna.org", mode)
	}
	http.ServeContent(&activityWriter{ResponseWriter: w, ctx: ctx, idle: s.cfg.Limits.IdleTimeout, progress: progress}, r, res.Title, res.Modified, &cancelReader{ctx: r.Context(), ReadSeekCloser: stream, progress: progress})
}

type cancelReader struct {
	progress func()
	ctx      context.Context
	ReadSeekCloser
}

func (r *cancelReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	n, e := r.ReadSeekCloser.Read(p)
	if n > 0 && r.progress != nil {
		r.progress()
	}
	return n, e
}

type boundedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		select {
		case l.slots <- struct{}{}:
			return &boundedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			c.Close()
		}
	}
}

type boundedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *boundedConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }

// activityWriter bounds stalled network writes independently of total playback
// time. Request context cancellation closes the source reader as well.
type activityWriter struct {
	http.ResponseWriter
	ctx      context.Context
	idle     time.Duration
	progress func()
}

func (w *activityWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *activityWriter) Write(p []byte) (int, error) {
	deadline := time.Now().Add(w.idle)
	if d, ok := w.ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(deadline)
	n, e := w.ResponseWriter.Write(p)
	if n > 0 {
		w.progress()
	}
	return n, e
}

// Done is closed only after sockets, active readers and protocol workers are joined.
func (s *Service) Done() <-chan struct{} { return s.done }

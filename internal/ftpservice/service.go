// Package ftpservice provides bounded, subject-isolated passive FTPS. It never
// accepts a client-selected OS root or treats management login as business auth.
package ftpservice

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	ftp "github.com/fclairamb/ftpserverlib"
	"happy.local/happy/internal/webdavservice"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

type Access interface {
	ServiceID() string
	SubjectID() string
	Context() context.Context
	Check() error
	AdmitMutation(func() error) error
	Close()
}
type Authority interface {
	Authenticate(context.Context, netip.Addr, string, string) (Access, error)
}
type Resources = webdavservice.Resources
type Config struct {
	ControlListen                                string
	PassiveFirst, PassiveLast                    int
	AllowedClients                               []netip.Prefix
	ServiceID                                    string
	ImplicitTLS                                  bool
	MaxSessions                                  int
	IdleTimeout, TransferTimeout, SessionTimeout time.Duration
}

var ErrUnavailable = errors.New("FTPS unavailable")
var ErrPolicy = errors.New("FTPS policy invalid")
var ErrUnsupported = errors.New("FTPS operation unsupported")

type session struct {
	raw                 *ownedConn
	cc                  ftp.ClientContext
	ctx                 context.Context
	cancel              context.CancelFunc
	access              Access
	accessCtx           context.Context
	stopAccess          func() bool
	controlTLS, dataTLS *tls.Config
	done                sync.Once
}
type Service struct {
	controlListener   net.Listener
	cfg               Config
	authority         Authority
	resources         Resources
	server            *ftp.FtpServer
	tls               *tls.Config
	ctx               context.Context
	cancel            context.CancelFunc
	mu                sync.Mutex
	closed            bool
	sessions          map[string]*session
	passive           map[int]*session
	listeners         map[net.Listener]*session
	sockets           map[*ownedConn]bool
	sessionsWG, opsWG sync.WaitGroup
	serveDone, done   chan struct{}
	closeOnce         sync.Once
	address           string
	controlPort       int
}

func validate(c Config) (Config, error) {
	return validateEndpoint(c, false)
}

// PrivatePair is deliberately narrower than Addr.IsPrivate: IPv6, mapped IPv4,
// broad audiences, unspecified and link-local addresses are not FTPS targets.
func PrivatePair(listen, peer netip.Addr) bool {
	return listen.Is4() && peer.Is4() && listen.IsPrivate() && peer.IsPrivate() && listen != peer
}

func validateEndpoint(c Config, private bool) (Config, error) {
	a, e := netip.ParseAddrPort(c.ControlListen)
	if e != nil || !a.Addr().Is4() || !private && !a.Addr().IsLoopback() || (a.Port() != 0 && a.Port() < 1024) || c.ServiceID == "" || len(c.ServiceID) > 128 || c.PassiveFirst < 1024 || c.PassiveLast < c.PassiveFirst || c.PassiveLast > 65535 || c.PassiveLast-c.PassiveFirst > 31 || len(c.AllowedClients) < 1 || len(c.AllowedClients) > 8 {
		return c, ErrPolicy
	}
	if private {
		if c.ControlListen != a.String() || a.Port() == 0 || c.passivePort(int(a.Port())) ||
			len(c.AllowedClients) != 1 || c.AllowedClients[0].Bits() != 32 ||
			!PrivatePair(a.Addr(), c.AllowedClients[0].Addr()) {
			return c, ErrPolicy
		}
	} else {
		for _, p := range c.AllowedClients {
			if !p.IsValid() || !p.Addr().Is4() || !p.Addr().IsLoopback() || p.Bits() < 8 || p != p.Masked() {
				return c, ErrPolicy
			}
		}
	}
	if c.MaxSessions == 0 {
		c.MaxSessions = 8
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = 15 * time.Second
	}
	if c.TransferTimeout == 0 {
		c.TransferTimeout = 2 * time.Minute
	}
	if c.SessionTimeout == 0 {
		c.SessionTimeout = time.Hour
	}
	if c.MaxSessions < 1 || c.MaxSessions > 32 || c.IdleTimeout < time.Second || c.IdleTimeout > time.Minute || c.TransferTimeout < time.Second || c.TransferTimeout > time.Hour || c.SessionTimeout < c.TransferTimeout || c.SessionTimeout > 24*time.Hour {
		return c, ErrPolicy
	}
	c.AllowedClients = append([]netip.Prefix(nil), c.AllowedClients...)
	return c, nil
}
func (c Config) passivePort(port int) bool {
	return port >= c.PassiveFirst && port <= c.PassiveLast
}

// With an automatic control port, the kernel can choose a passive port.
// Hold each such choice temporarily so the next bind cannot pick it again.
// There are at most 32 validated passive ports.
func listenControl(c Config, listen func(string, string) (net.Listener, error)) (net.Listener, error) {
	var overlaps []net.Listener
	defer func() {
		for _, l := range overlaps {
			_ = l.Close()
		}
	}()
	for attempts := c.PassiveLast - c.PassiveFirst + 2; attempts > 0; attempts-- {
		l, err := listen("tcp4", c.ControlListen)
		if err != nil {
			return nil, err
		}
		if !c.passivePort(l.Addr().(*net.TCPAddr).Port) {
			return l, nil
		}
		overlaps = append(overlaps, l)
	}
	return nil, ErrPolicy
}

func Start(parent context.Context, c Config, tlsConfig *tls.Config, authority Authority, resources Resources) (*Service, error) {
	return start(parent, c, tlsConfig, authority, resources, false)
}

// StartPrivate is an explicit caller opt-in, not a new default for existing
// FTP services. The listener and its passive ports use one private IP and accept
// only one distinct private client IP, with normal account and TLS checks.
func StartPrivate(parent context.Context, c Config, tlsConfig *tls.Config, authority Authority, resources Resources) (*Service, error) {
	return start(parent, c, tlsConfig, authority, resources, true)
}

func start(parent context.Context, c Config, tlsConfig *tls.Config, authority Authority, resources Resources, private bool) (*Service, error) {
	var e error
	if private {
		c, e = validateEndpoint(c, true)
	} else {
		c, e = ResolveLaunchConfig(c)
	}
	if e != nil || parent == nil || parent.Err() != nil || authority == nil || resources == nil || resources.ServiceID() != c.ServiceID {
		return nil, ErrPolicy
	}
	if tlsConfig == nil || len(tlsConfig.Certificates) != 1 || len(tlsConfig.Certificates[0].Certificate) < 1 || tlsConfig.GetCertificate != nil || tlsConfig.GetConfigForClient != nil || tlsConfig.ClientAuth != tls.NoClientCert {
		return nil, ErrPolicy
	}
	leaf, e := x509.ParseCertificate(tlsConfig.Certificates[0].Certificate[0])
	if e != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, ErrPolicy
	}
	if private && leaf.VerifyHostname(netip.MustParseAddrPort(c.ControlListen).Addr().String()) != nil {
		return nil, ErrPolicy
	}
	template := tlsConfig.Clone()
	if template.MinVersion < tls.VersionTLS12 {
		template.MinVersion = tls.VersionTLS12
	}
	if template.MaxVersion != 0 && template.MaxVersion < template.MinVersion {
		return nil, ErrPolicy
	}
	template.SessionTicketsDisabled = false
	ctx, cancel := context.WithCancel(parent)
	s := &Service{cfg: c, authority: authority, resources: resources, tls: template, ctx: ctx, cancel: cancel, sessions: map[string]*session{}, passive: map[int]*session{}, listeners: map[net.Listener]*session{}, sockets: map[*ownedConn]bool{}, serveDone: make(chan struct{}), done: make(chan struct{})}
	l, e := listenControl(c, net.Listen)
	if e != nil {
		cancel()
		return nil, e
	}
	s.address = l.Addr().String()
	s.controlPort = l.Addr().(*net.TCPAddr).Port
	listener := &ownedListener{Listener: l, service: s, control: true}
	s.listeners[listener] = nil
	s.tls.GetConfigForClient = s.clientTLS
	server := ftp.NewFtpServer(s)
	server.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	s.server = server
	s.controlListener = listener
	// Upstream deliberately does not TLS-wrap caller-supplied listeners. Its
	// implicit mode flag alone is not transport proof: wrap before handing it over.
	if c.ImplicitTLS {
		s.controlListener = tls.NewListener(listener, s.tls)
	}
	if e = server.Listen(); e != nil {
		l.Close()
		cancel()
		return nil, e
	}
	go func() { defer close(s.serveDone); _ = server.Serve(); s.initiateClose() }()
	context.AfterFunc(ctx, s.initiateClose)
	return s, nil
}

// ListenerOccupancy is a transient aggregate. It contains no session identifiers,
// identities or peer addresses. Port reservations do not count transfers.
type ListenerOccupancy struct {
	ControlConnections   int `json:"controlConnections"`
	PassivePortsReserved int `json:"passivePortsReserved"`
}

// Occupancy is a snapshot of the already-owned listener, not a health probe.
func (s *Service) Occupancy() *ListenerOccupancy {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ctx.Err() != nil {
		return nil
	}
	return &ListenerOccupancy{ControlConnections: len(s.sessions), PassivePortsReserved: len(s.passive)}
}

func (s *Service) Address() string       { return s.address }
func (s *Service) Done() <-chan struct{} { return s.done }
func (s *Service) GetSettings() (*ftp.Settings, error) {
	mode := ftp.MandatoryEncryption
	if s.cfg.ImplicitTLS {
		mode = ftp.ImplicitEncryption
	}
	return &ftp.Settings{Listener: s.controlListener, ListenAddr: s.address, PublicHost: strings.Split(s.address, ":")[0], PassiveTransferPortRange: ftp.PortRange{Start: s.cfg.PassiveFirst, End: s.cfg.PassiveLast}, PassiveTransferPortMultiplexing: false, IdleTimeout: int(s.cfg.IdleTimeout / time.Second), ConnectionTimeout: int(s.cfg.TransferTimeout / time.Second), TLSRequired: mode, DisableActiveMode: true, PasvConnectionsCheck: ftp.IPMatchRequired, ActiveConnectionsCheck: ftp.IPMatchRequired, DisableSite: true, DisableMFMT: true, DisableLISTArgs: true, DisableSTAT: true, EnableCOMB: false, DeflateCompressionLevel: 0, DefaultTransferType: ftp.TransferTypeBinary}, nil
}
func (s *Service) GetTLSConfig() (*tls.Config, error) { return s.tls, nil }
func (s *Service) clientTLS(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	local, ok := hello.Conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, ErrPolicy
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrUnavailable
	}
	if local.Port == s.controlPort {
		rec := s.sessions[hello.Conn.RemoteAddr().String()]
		s.mu.Unlock()
		if rec == nil || rec.ctx.Err() != nil {
			return nil, ErrUnavailable
		}
		return rec.controlTLS, nil
	}
	rec := s.passive[local.Port]
	var a Access
	if rec != nil {
		a = rec.access
	}
	s.mu.Unlock()
	// Authority can acquire Gateway locks. Never invoke it under transport ownership.
	if rec == nil || rec.ctx.Err() != nil || a == nil || a.Check() != nil {
		return nil, ErrUnavailable
	}
	return rec.dataTLS, nil
}
func (s *Service) ClientConnected(cc ftp.ClientContext) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.sessions[cc.RemoteAddr().String()]
	if s.closed || rec == nil {
		return "Unavailable", ErrUnavailable
	}
	rec.cc = cc
	return "Happy FTPS; protected control-session reuse required", nil
}
func (s *Service) ClientDisconnected(cc ftp.ClientContext) {
	s.mu.Lock()
	rec := s.sessions[cc.RemoteAddr().String()]
	if rec != nil {
		delete(s.sessions, cc.RemoteAddr().String())
	}
	s.mu.Unlock()
	if rec == nil {
		return
	}
	s.closeSession(rec)
	if rec.stopAccess != nil {
		rec.stopAccess()
	}
	if rec.access != nil {
		rec.access.Close()
	}
	rec.done.Do(s.sessionsWG.Done)
}
func (s *Service) AuthUser(cc ftp.ClientContext, user, password string) (ftp.ClientDriver, error) {
	if !cc.HasTLSForControl() || user == "" || len(user) > 128 || strings.EqualFold(user, "anonymous") || password == "" || len(password) > 1024 {
		return nil, os.ErrPermission
	}
	s.mu.Lock()
	rec := s.sessions[cc.RemoteAddr().String()]
	if rec == nil || s.closed || rec.access != nil {
		s.mu.Unlock()
		return nil, os.ErrPermission
	}
	s.mu.Unlock()
	peer, err := netip.ParseAddrPort(cc.RemoteAddr().String())
	if err != nil {
		return nil, os.ErrPermission
	}
	a, err := s.authority.Authenticate(rec.ctx, peer.Addr().Unmap(), user, password)
	if err != nil || a == nil {
		return nil, os.ErrPermission
	}
	accessCtx := a.Context()
	if accessCtx == nil || a.ServiceID() != s.cfg.ServiceID || a.SubjectID() == "" || len(a.SubjectID()) > 128 || a.Check() != nil {
		a.Close()
		return nil, os.ErrPermission
	}
	s.mu.Lock()
	if s.closed || rec.ctx.Err() != nil || accessCtx.Err() != nil {
		s.mu.Unlock()
		a.Close()
		return nil, ErrUnavailable
	}
	rec.access = a
	rec.accessCtx = accessCtx
	rec.stopAccess = context.AfterFunc(accessCtx, func() { s.closeSession(rec) })
	s.mu.Unlock()
	return &privateFS{service: s, access: a, ctx: rec.ctx, control: cc}, nil
}
func (s *Service) WrapPassiveListenerForClient(cc ftp.ClientContext, l net.Listener) (net.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.sessions[cc.RemoteAddr().String()]
	a, ok := l.Addr().(*net.TCPAddr)
	control, ok2 := cc.LocalAddr().(*net.TCPAddr)
	// A canceled grant may be waiting for its asynchronous session cleanup.
	// Do not publish a passive reservation in that gap.
	if s.closed || rec == nil || rec.access == nil || rec.ctx.Err() != nil ||
		rec.accessCtx == nil || rec.accessCtx.Err() != nil || !ok || !ok2 || !a.IP.Equal(control.IP) || a.Port < s.cfg.PassiveFirst || a.Port > s.cfg.PassiveLast {
		return nil, ErrPolicy
	}
	wrapped := &ownedListener{Listener: l, service: s, session: rec}
	s.listeners[wrapped] = rec
	s.passive[a.Port] = rec
	return wrapped, nil
}
func (s *Service) closeSession(rec *session) {
	rec.cancel()
	s.mu.Lock()
	sockets := []net.Conn{rec.raw}
	listeners := []net.Listener{}
	for l, r := range s.listeners {
		if r == rec {
			listeners = append(listeners, l)
		}
	}
	for c := range s.sockets {
		if c.session == rec {
			sockets = append(sockets, c)
		}
	}
	cc := rec.cc
	s.mu.Unlock()
	for _, l := range listeners {
		l.Close()
	}
	for _, c := range sockets {
		c.Close()
	}
	if cc != nil {
		cc.Close()
	}
}

// Revoke closes existing socket leases synchronously without invoking policy or
// waiting for VFS handlers. Safe under an owner's authority lock; Close joins work.
func (s *Service) Revoke() { s.initiateClose() }
func (s *Service) initiateClose() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		listeners := make([]net.Listener, 0, len(s.listeners))
		for l := range s.listeners {
			listeners = append(listeners, l)
		}
		sockets := make([]net.Conn, 0, len(s.sockets))
		for c := range s.sockets {
			sockets = append(sockets, c)
		}
		sessions := make([]*session, 0, len(s.sessions))
		for _, r := range s.sessions {
			sessions = append(sessions, r)
		}
		s.mu.Unlock()
		s.cancel()
		for _, l := range listeners {
			l.Close()
		}
		for _, c := range sockets {
			c.Close()
		}
		go func() {
			_ = s.server.Stop()
			for _, r := range sessions {
				s.closeSession(r)
			}
			<-s.serveDone
			s.sessionsWG.Wait()
			s.opsWG.Wait()
			close(s.done)
		}()
	})
}
func (s *Service) Close(ctx context.Context) error {
	if ctx == nil {
		return ErrPolicy
	}
	s.initiateClose()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ResolveConfig normalizes the persisted contract without opening sockets or
// touching storage. Older records may contain a non-runnable port pairing.
func ResolveConfig(c Config) (Config, error) { return validate(c) }

// ResolveLaunchConfig also checks that the selected control socket does not
// consume a passive port. Apply at review and startup, not when decoding
// persisted records: an operator must still be able to reopen and fix them.
func ResolveLaunchConfig(c Config) (Config, error) {
	c, err := ResolveConfig(c)
	if err != nil {
		return c, err
	}
	if c.passivePort(int(netip.MustParseAddrPort(c.ControlListen).Port())) {
		return c, ErrPolicy
	}
	return c, nil
}

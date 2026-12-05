package ftpservice

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

type ownedListener struct {
	net.Listener
	service *Service
	session *session
	control bool
	once    sync.Once
}

func (l *ownedListener) Accept() (net.Conn, error) {
	for {
		raw, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		s := l.service
		peer, e := netip.ParseAddrPort(raw.RemoteAddr().String())
		allowed := false
		if e == nil {
			for _, p := range s.cfg.AllowedClients {
				allowed = allowed || p.Contains(peer.Addr().Unmap())
			}
		}
		if !allowed {
			raw.Close()
			continue
		}
		s.mu.Lock()
		if s.closed || (l.session != nil && (l.session.ctx.Err() != nil || peer.Addr().Unmap() != netip.MustParseAddrPort(l.session.raw.RemoteAddr().String()).Addr().Unmap())) {
			closed := s.closed
			s.mu.Unlock()
			raw.Close()
			if closed {
				return nil, net.ErrClosed
			}
			continue
		}
		if l.control && len(s.sessions) >= s.cfg.MaxSessions {
			s.mu.Unlock()
			raw.Close()
			continue
		}
		rec := l.session
		hard := time.Now().Add(s.cfg.TransferTimeout)
		if l.control {
			ctx, cancel := context.WithCancel(s.ctx)
			rec = &session{ctx: ctx, cancel: cancel}
			hard = time.Now().Add(s.cfg.SessionTimeout)
			var key [32]byte
			if _, e = rand.Read(key[:]); e != nil {
				s.mu.Unlock()
				raw.Close()
				cancel()
				return nil, e
			}
			rec.controlTLS = s.tls.Clone()
			rec.controlTLS.GetConfigForClient = nil
			rec.controlTLS.SetSessionTicketKeys([][32]byte{key})
			rec.dataTLS = rec.controlTLS.Clone()
			rec.dataTLS.SetSessionTicketKeys([][32]byte{key})
			rec.dataTLS.VerifyConnection = func(cs tls.ConnectionState) error {
				if !cs.DidResume {
					return errors.New("FTPS data requires exact control-session TLS resumption")
				}
				return nil
			}
			s.sessionsWG.Add(1)
		}
		conn := &ownedConn{Conn: raw, service: s, session: rec, hard: hard}
		s.sockets[conn] = true
		if l.control {
			rec.raw = conn
			s.sessions[raw.RemoteAddr().String()] = rec
		}
		s.mu.Unlock()
		return conn, nil
	}
}
func (l *ownedListener) Close() error {
	var e error
	l.once.Do(func() {
		e = l.Listener.Close()
		s := l.service
		s.mu.Lock()
		delete(s.listeners, l)
		if !l.control {
			port := l.Addr().(*net.TCPAddr).Port
			if s.passive[port] == l.session {
				delete(s.passive, port)
			}
		}
		s.mu.Unlock()
	})
	return e
}

type ownedConn struct {
	net.Conn
	service               *Service
	session               *session
	hard                  time.Time
	mu                    sync.Mutex
	readLimit, writeLimit time.Time
	once                  sync.Once
}

func (c *ownedConn) limit(requested time.Time) time.Time {
	d := time.Now().Add(c.service.cfg.IdleTimeout)
	if c.hard.Before(d) {
		d = c.hard
	}
	if !requested.IsZero() && requested.Before(d) {
		d = requested
	}
	return d
}
func (c *ownedConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	e := c.Conn.SetReadDeadline(c.limit(c.readLimit))
	c.mu.Unlock()
	if e != nil {
		return 0, e
	}
	return c.Conn.Read(b)
}
func (c *ownedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	e := c.Conn.SetWriteDeadline(c.limit(c.writeLimit))
	c.mu.Unlock()
	if e != nil {
		return 0, e
	}
	return c.Conn.Write(b)
}
func (c *ownedConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readLimit = t
	c.writeLimit = t
	return c.Conn.SetDeadline(c.limit(t))
}
func (c *ownedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readLimit = t
	return c.Conn.SetReadDeadline(c.limit(t))
}
func (c *ownedConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeLimit = t
	return c.Conn.SetWriteDeadline(c.limit(t))
}
func (c *ownedConn) Close() error {
	var e error
	c.once.Do(func() { e = c.Conn.Close(); c.service.mu.Lock(); delete(c.service.sockets, c); c.service.mu.Unlock() })
	return e
}

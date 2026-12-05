package core

import (
	"net"
	"sync"
)

// Admission is bounded before a worker/HTTP connection goroutine is created.
type cappedListener struct {
	allow  func(net.Addr) bool
	reject func(string)
	net.Listener
	local, global chan struct{}
}
type cappedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *cappedConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }
func (l *cappedListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		if l.allow != nil && !l.allow(c.RemoteAddr()) {
			if l.reject != nil {
				l.reject("source_rejected")
			}
			c.Close()
			continue
		}
		select {
		case l.local <- struct{}{}:
		default:
			if l.reject != nil {
				l.reject("local_budget_rejected")
			}
			c.Close()
			continue
		}
		select {
		case l.global <- struct{}{}:
			return &cappedConn{Conn: c, release: func() { <-l.local; <-l.global }}, nil
		default:
			if l.reject != nil {
				l.reject("global_budget_rejected")
			}
			<-l.local
			c.Close()
		}
	}
}

func (c *cappedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return net.ErrClosed
}

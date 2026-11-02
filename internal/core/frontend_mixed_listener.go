package core

import (
	"bufio"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

// Protocol selection happens once, before net/http sees the connection. An
// admitted peer cannot stall acceptance of another: upstream admission bounds
// the worker count, and Close joins every pre-dispatch worker.
type frontendProtocolListener struct {
	net.Listener
	config    *tls.Config
	ready     chan net.Conn
	errors    chan error
	done      chan struct{}
	once      sync.Once
	mu        sync.Mutex
	closed    bool
	pending   map[net.Conn]bool
	workers   sync.WaitGroup
	plaintext map[*frontendPrefixConn]bool
}
type frontendPrefixConn struct {
	onClose   func()
	closeOnce sync.Once
	net.Conn
	reader *bufio.Reader
}

func (c *frontendPrefixConn) Close() error {
	e := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return e
}
func (c *frontendPrefixConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func newFrontendProtocolListener(base net.Listener, config *tls.Config) net.Listener {
	l := &frontendProtocolListener{Listener: base, config: config.Clone(), ready: make(chan net.Conn), errors: make(chan error, 1), done: make(chan struct{}), pending: map[net.Conn]bool{}, plaintext: map[*frontendPrefixConn]bool{}}
	l.workers.Add(1)
	go l.pump()
	return l
}
func (l *frontendProtocolListener) pump() {
	defer l.workers.Done()
	var backoff time.Duration
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			if temporary, ok := e.(net.Error); ok && temporary.Temporary() {
				if backoff == 0 {
					backoff = 5 * time.Millisecond
				} else {
					backoff *= 2
				}
				if backoff > time.Second {
					backoff = time.Second
				}
				timer := time.NewTimer(backoff)
				select {
				case <-timer.C:
				case <-l.done:
					timer.Stop()
					return
				}
				continue
			}
			select {
			case l.errors <- e:
			default:
			}
			return
		}
		backoff = 0
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			c.Close()
			return
		}
		l.pending[c] = true
		l.workers.Add(1)
		l.mu.Unlock()
		go l.classify(c)
	}
}
func (l *frontendProtocolListener) classify(c net.Conn) {
	defer l.workers.Done()
	dispatched := false
	var prefixConn *frontendPrefixConn
	defer func() {
		l.mu.Lock()
		delete(l.pending, c)
		l.mu.Unlock()
		if !dispatched {
			if prefixConn != nil {
				prefixConn.Close()
			} else {
				c.Close()
			}
		}
	}()
	if c.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return
	}
	reader := bufio.NewReaderSize(c, 16)
	prefix, e := reader.Peek(1)
	if e != nil {
		return
	}
	wrapped := &frontendPrefixConn{Conn: c, reader: reader}
	prefixConn = wrapped
	var selected net.Conn
	if prefix[0] == 0x16 {
		selected = tls.Server(wrapped, l.config)
	} else if prefix[0] >= 'A' && prefix[0] <= 'Z' {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return
		}
		l.plaintext[wrapped] = true
		wrapped.onClose = func() { l.mu.Lock(); delete(l.plaintext, wrapped); l.mu.Unlock() }
		l.mu.Unlock()
		selected = wrapped
	} else {
		return
	}
	if c.SetReadDeadline(time.Time{}) != nil {
		return
	}
	select {
	case l.ready <- selected:
		dispatched = true
	case <-l.done:
	}
}
func (l *frontendProtocolListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.ready:
		return c, nil
	case e := <-l.errors:
		return nil, e
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *frontendProtocolListener) Close() error {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		close(l.done)
		l.mu.Unlock()
		l.Listener.Close()
		l.mu.Lock()
		for c := range l.pending {
			c.Close()
		}
		l.mu.Unlock()
		l.workers.Wait()
	})
	return nil
}

func (l *frontendProtocolListener) closePlaintext() {
	l.mu.Lock()
	connections := make([]*frontendPrefixConn, 0, len(l.plaintext))
	for c := range l.plaintext {
		connections = append(connections, c)
	}
	l.mu.Unlock()
	for _, c := range connections {
		c.Close()
	}
}

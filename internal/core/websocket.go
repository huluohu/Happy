package core

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type websocketContextKey struct{}
type websocketTunnel struct {
	requestContext context.Context
	owner          *forward
	revision       uint64
	lifetime       time.Duration
	key            string
	mu             sync.Mutex
	once           sync.Once
	closed         bool
	upstream       io.ReadWriteCloser
	downstream     net.Conn
	timer          *time.Timer
}

func websocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}
func websocketLifetime(s Spec) time.Duration {
	n := s.WebSocketMaxSeconds
	if n == 0 {
		n = 600
	}
	return time.Duration(n) * time.Second
}
func validWebsocketRequest(r *http.Request) bool {
	if r.Method != "GET" || !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") || !connectionUpgrade(r.Header.Values("Connection")) || len(r.Header.Values("Sec-WebSocket-Version")) != 1 || r.Header.Get("Sec-WebSocket-Version") != "13" || len(r.Header.Values("Sec-WebSocket-Key")) != 1 {
		return false
	}
	key, e := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")))
	return e == nil && len(key) == 16
}
func (t *websocketTunnel) attachUpstream(u io.ReadWriteCloser) bool {
	f := t.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.revision != t.revision || t.requestContext != nil && t.requestContext.Err() != nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.upstream = u
	t.timer = time.AfterFunc(t.lifetime, t.Close)
	f.tunnels[t] = true
	return true
}
func (t *websocketTunnel) attachDownstream(c net.Conn) bool {
	f := t.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	if f.closed || f.revision != t.revision || t.closed || t.requestContext != nil && t.requestContext.Err() != nil {
		return false
	}
	t.downstream = c
	return true
}
func (t *websocketTunnel) Close() {
	t.once.Do(func() {
		t.mu.Lock()
		t.closed = true
		up, down, timer := t.upstream, t.downstream, t.timer
		t.mu.Unlock()
		if timer != nil {
			timer.Stop()
		}
		if down != nil {
			down.Close()
		}
		if up != nil {
			up.Close()
		}
		t.owner.mu.Lock()
		delete(t.owner.tunnels, t)
		t.owner.mu.Unlock()
	})
}

type tunnelBody struct {
	io.ReadWriteCloser
	tunnel *websocketTunnel
}

func (b *tunnelBody) Close() error { b.tunnel.Close(); return nil }

type websocketWriter struct {
	http.ResponseWriter
	tunnel *websocketTunnel
}

func (w *websocketWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *websocketWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	// Authentication, response policy and access logging can wrap the
	// downstream writer. Traverse only their standard ResponseController
	// Unwrap chain, after all request admission gates have succeeded.
	c, b, e := http.NewResponseController(w.ResponseWriter).Hijack()
	if errors.Is(e, http.ErrNotSupported) {
		return nil, nil, errors.New("hijack_unavailable")
	}
	if e != nil {
		return nil, nil, e
	}
	if !w.tunnel.attachDownstream(c) {
		c.Close()
		return nil, nil, errors.New("websocket_stale")
	}
	return c, b, nil
}
func verifyWebsocketResponse(r *http.Response) error {
	t, ok := r.Request.Context().Value(websocketContextKey{}).(*websocketTunnel)
	if !ok {
		return errors.New("unsolicited_upgrade")
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !connectionUpgrade(r.Header.Values("Connection")) || len(r.Header.Values("Sec-WebSocket-Accept")) != 1 || r.Header.Get("Sec-WebSocket-Accept") != websocketAccept(t.key) {
		return errors.New("invalid_websocket_response")
	}
	selected := r.Header.Get("Sec-WebSocket-Protocol")
	if selected != "" {
		offered := false
		for _, list := range r.Request.Header.Values("Sec-WebSocket-Protocol") {
			for _, v := range strings.Split(list, ",") {
				if strings.TrimSpace(v) == selected {
					offered = true
				}
			}
		}
		if !offered {
			return errors.New("websocket_subprotocol_unoffered")
		}
	}
	u, ok := r.Body.(io.ReadWriteCloser)
	if !ok || !t.attachUpstream(u) {
		return errors.New("websocket_stale")
	}
	r.Body = &tunnelBody{ReadWriteCloser: u, tunnel: t}
	return nil
}

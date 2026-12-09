package terminalmanager

import (
	"context"
	"encoding/binary"
	"github.com/gorilla/websocket"
	"happy.local/happy/internal/managementorigin"
	"net/http"
	"time"
)

const Protocol = "happy-terminal.v1"

const terminalHeartbeat = "happy-terminal-idle"

// Bridge is a bounded transport, not account authorization. The management
// handler must authorize its formal session before calling, then consume a
// one-use original-owner ticket atomically in attach. Ticket is the first TLS
// protected binary application frame, never a URL/query or logged header.
// Binary frames:2+64lowercasehex ticket;0+input bytes;1+two uint16 dimensions.
// Output frames:0+raw PTY bytes. The UI must use a terminal renderer, never HTML.
func Bridge(w http.ResponseWriter, r *http.Request, origin string, attach func(context.Context, string) (*Session, error)) {
	bridge(w, r, origin, attach, 60*time.Second, 20*time.Second)
}

func bridge(w http.ResponseWriter, r *http.Request, origin string, attach func(context.Context, string) (*Session, error), readTimeout, heartbeatInterval time.Duration) {
	u, e := managementorigin.Parse(origin)
	protocols := websocket.Subprotocols(r)
	if e != nil || r.TLS == nil || r.Host != u.Host || r.Method != "GET" || r.URL.RawQuery != "" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin || len(protocols) != 1 || protocols[0] != Protocol || attach == nil {
		http.Error(w, "terminal_transport_denied", 403)
		return
	}
	upgrade := websocket.Upgrader{Subprotocols: []string{Protocol}, CheckOrigin: func(*http.Request) bool { return true }, HandshakeTimeout: 3 * time.Second, ReadBufferSize: 4096, WriteBufferSize: 4096, EnableCompression: false}
	conn, e := upgrade.Upgrade(w, r, nil)
	if e != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(4097)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	kind, raw, e := conn.ReadMessage()
	if e != nil || kind != websocket.BinaryMessage || len(raw) != 65 || raw[0] != 2 {
		clear(raw)
		return
	}
	for _, b := range raw[1:] {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			clear(raw)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	ticket := string(raw[1:])
	clear(raw)
	session, e := attach(ctx, ticket)
	ticket = ""
	if e != nil || session == nil {
		return
	}
	writerDone := make(chan struct{})
	if !session.bindTransport(func() { _ = conn.Close() }, writerDone) {
		return
	}
	go func() {
		defer close(writerDone)
		defer conn.Close()
		for {
			b, e := session.Read(ctx)
			if e != nil {
				return
			}
			packet := make([]byte, len(b)+1)
			copy(packet[1:], b)
			clear(b)
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			e = conn.WriteMessage(websocket.BinaryMessage, packet)
			clear(packet)
			if e != nil {
				return
			}
		}
	}()
	// WebSocket control frames keep an otherwise idle browser responsive;
	// they never count as input or extend the approved process lifetime.
	// Gorilla permits WriteControl alongside the PTY's single data writer.
	conn.SetPongHandler(func(data string) error {
		if data != terminalHeartbeat {
			return nil
		}
		return conn.SetReadDeadline(time.Now().Add(readTimeout))
	})
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		t := time.NewTicker(heartbeatInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if e := conn.WriteControl(websocket.PingMessage, []byte(terminalHeartbeat), time.Now().Add(5*time.Second)); e != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	defer func() {
		cancel()
		session.Close()
		<-heartbeatDone
	}()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
		kind, raw, e = conn.ReadMessage()
		if e != nil {
			return
		}
		valid := kind == websocket.BinaryMessage && len(raw) > 0
		if valid {
			switch raw[0] {
			case 0:
				valid = len(raw) > 1 && len(raw) <= 4097
				if valid {
					valid = session.Input(raw[1:]) == nil
				}
			case 1:
				valid = len(raw) == 5
				if valid {
					valid = session.Resize(binary.BigEndian.Uint16(raw[1:3]), binary.BigEndian.Uint16(raw[3:5])) == nil
				}
			default:
				valid = false
			}
		}
		clear(raw)
		if !valid {
			return
		}
	}
}
func (s *Session) bindTransport(stop func(), done <-chan struct{}) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.transportStop != nil {
		return false
	}
	s.transportStop = stop
	s.transportDone = done
	return true
}

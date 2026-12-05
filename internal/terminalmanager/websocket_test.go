//go:build linux

package terminalmanager

import (
	"bytes"
	"context"
	"github.com/gorilla/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebSocketActualPTYRoundtripAndRevocation(t *testing.T) {
	m, e := New([]Profile{{Name: "upper", Executable: "/usr/bin/tr", Args: []string{"a-z", "A-Z"}, Directory: terminalPrivateDir(t)}}, Limits{Duration: 2 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s, e := m.Start(context.Background(), "upper", 24, 80)
	if e != nil {
		t.Fatal(e)
	}
	var origin string
	handlerDone := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		Bridge(w, r, origin, func(ctx context.Context, ticket string) (*Session, error) {
			if ticket != strings.Repeat("a", 64) {
				return nil, ErrInvalid
			}
			return s, nil
		})
	}))
	defer server.Close()
	origin = server.URL
	d := websocket.Dialer{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), Subprotocols: []string{"happy-terminal.v1"}, HandshakeTimeout: time.Second}
	c, _, e := d.Dial("wss"+strings.TrimPrefix(origin, "https")+"/terminal", http.Header{"Origin": []string{origin}})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	if e = c.WriteMessage(websocket.BinaryMessage, append([]byte{2}, []byte(strings.Repeat("a", 64))...)); e != nil {
		t.Fatal(e)
	}
	if e = c.WriteMessage(websocket.BinaryMessage, append([]byte{0}, []byte("owned-websocket-pty\n")...)); e != nil {
		t.Fatal(e)
	}
	var output []byte
	for !bytes.Contains(output, []byte("OWNED-WEBSOCKET-PTY")) {
		kind, b, e := c.ReadMessage()
		if e != nil {
			t.Fatal(e)
		}
		if kind != websocket.BinaryMessage || len(b) < 1 || b[0] != 0 {
			t.Fatal("invalid output frame")
		}
		output = append(output, b[1:]...)
	}
	if e = c.WriteMessage(websocket.BinaryMessage, []byte{1, 0, 30, 0, 100}); e != nil {
		t.Fatal(e)
	}
	s.Close()
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("revocation did not stop transport")
	}
}
func TestWebSocketRejectsWrongOriginBeforeAttach(t *testing.T) {
	var origin string
	called := make(chan bool, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Bridge(w, r, origin, func(context.Context, string) (*Session, error) { called <- true; return nil, ErrInvalid })
	}))
	defer server.Close()
	origin = server.URL
	d := websocket.Dialer{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), Subprotocols: []string{"happy-terminal.v1"}}
	c, r, e := d.Dial("wss"+strings.TrimPrefix(origin, "https")+"/terminal", http.Header{"Origin": []string{"https://wrong.test:8443"}})
	if c != nil {
		c.Close()
	}
	if e == nil || r == nil || r.StatusCode != 403 {
		t.Fatal("cross origin accepted", e)
	}
	select {
	case <-called:
		t.Fatal("attach called")
	default:
	}
}

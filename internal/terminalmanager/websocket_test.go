//go:build linux

package terminalmanager

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/sys/unix"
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
	handlerDone := make(chan struct{})
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		Bridge(w, r, origin, func(ctx context.Context, ticket string) (*Session, error) {
			if ticket != strings.Repeat("a", 64) {
				return nil, ErrInvalid
			}
			return s, nil
		})
	})
	server.StartTLS()
	defer server.Close()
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
	sendAndAwait := func(input, output string) {
		t.Helper()
		if e := c.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
			t.Fatal(e)
		}
		if e := c.WriteMessage(websocket.BinaryMessage, append([]byte{0}, []byte(input)...)); e != nil {
			t.Fatal(e)
		}
		var received []byte
		for !bytes.Contains(received, []byte(output)) {
			kind, b, e := c.ReadMessage()
			if e != nil {
				t.Fatal(e)
			}
			if kind != websocket.BinaryMessage || len(b) < 1 || b[0] != 0 {
				t.Fatal("invalid output frame")
			}
			received = append(received, b[1:]...)
		}
	}
	sendAndAwait("owned-websocket-pty\n", "OWNED-WEBSOCKET-PTY")
	// Use asymmetric dimensions wider than a byte to exercise the actual
	// network byte order. The next ordered input is a barrier, not a sleep.
	if e = c.WriteMessage(websocket.BinaryMessage, []byte{1, 1, 7, 1, 42}); e != nil {
		t.Fatal(e)
	}
	sendAndAwait("after-resize\n", "AFTER-RESIZE")
	s.mu.Lock()
	observed, e := unix.IoctlGetWinsize(s.fd, unix.TIOCGWINSZ)
	s.mu.Unlock()
	if e != nil || observed.Row != 263 || observed.Col != 298 {
		t.Fatalf("WSS resize did not reach the Linux PTY: observed=%+v err=%v", observed, e)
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

func TestWebSocketHeartbeatKeepsOnlyResponsiveIdleSession(t *testing.T) {
	for _, responsive := range []bool{true, false} {
		name := "unresponsive"
		if responsive {
			name = "responsive"
		}
		t.Run(name, func(t *testing.T) {
			const timeout = 300 * time.Millisecond
			const interval = 40 * time.Millisecond
			m, e := New([]Profile{{Name: "upper", Executable: "/usr/bin/tr", Args: []string{"a-z", "A-Z"}, Directory: terminalPrivateDir(t)}}, Limits{Duration: 3 * time.Second})
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			s, e := m.Start(context.Background(), "upper", 24, 80)
			if e != nil {
				t.Fatal(e)
			}
			done := make(chan struct{})
			server := httptest.NewUnstartedServer(nil)
			origin := "https://" + server.Listener.Addr().String()
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				bridge(w, r, origin, func(_ context.Context, ticket string) (*Session, error) {
					if ticket != strings.Repeat("c", 64) {
						return nil, ErrInvalid
					}
					return s, nil
				}, timeout, interval)
			})
			server.StartTLS()
			defer server.Close()
			dialer := websocket.Dialer{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), Subprotocols: []string{Protocol}}
			c, _, e := dialer.Dial("wss"+strings.TrimPrefix(origin, "https")+"/terminal", http.Header{"Origin": []string{origin}})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			if e = c.WriteMessage(websocket.BinaryMessage, append([]byte{2}, []byte(strings.Repeat("c", 64))...)); e != nil {
				t.Fatal(e)
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if !responsive {
				pings := make(chan struct{}, 1)
				c.SetPingHandler(func(string) error {
					select {
					case pings <- struct{}{}:
					default:
					}
					return nil // Read control frames, but deliberately do not send a pong.
				})
				readDone := make(chan struct{})
				go func() {
					defer close(readDone)
					for {
						if _, _, err := c.ReadMessage(); err != nil {
							return
						}
					}
				}()
				defer func() { _ = c.Close(); <-readDone }()
				select {
				case <-pings:
				case <-time.After(timeout):
					t.Fatal("unresponsive peer did not receive the initial heartbeat")
				}
				select {
				case <-done:
					if !s.Exited() {
						t.Fatal("unresponsive terminal process remained live")
					}
				case <-time.After(2 * timeout):
					t.Fatal("unresponsive connection was not closed")
				}
				return
			}
			seen := make(chan struct{}, 1)
			pong := c.PingHandler()
			c.SetPingHandler(func(msg string) error {
				select {
				case seen <- struct{}{}:
				default:
				}
				return pong(msg)
			})
			read := make(chan error, 1)
			go func() {
				var output []byte
				for !bytes.Contains(output, []byte("HEARTBEAT-CANARY")) {
					kind, b, err := c.ReadMessage()
					if err != nil {
						read <- err
						return
					}
					if kind != websocket.BinaryMessage || len(b) < 1 || b[0] != 0 {
						read <- ErrInvalid
						return
					}
					output = append(output, b[1:]...)
				}
				read <- nil
			}()
			select {
			case <-seen:
			case <-time.After(timeout):
				t.Fatal("idle client was never sent a heartbeat")
			}
			select {
			case <-done:
				t.Fatal("responsive idle session closed")
			case <-time.After(2 * timeout):
			}
			if e = c.WriteMessage(websocket.BinaryMessage, append([]byte{0}, []byte("heartbeat-canary\n")...)); e != nil {
				t.Fatal(e)
			}
			if e = <-read; e != nil {
				t.Fatal(e)
			}
		})
	}
}

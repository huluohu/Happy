package core

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const wsKey = "dGhlIHNhbXBsZSBub25jZQ=="

func acceptKey(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}
func websocketFixture(t *testing.T) *httptest.Server {
	return websocketFixtureProtocol(t, false)
}
func websocketFixtureProtocol(t *testing.T, secure bool) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), ManagementCookieName) || strings.Contains(r.Header.Get("Cookie"), ManagementLoginIntentCookieName) || r.Header.Get("X-Happy-Session") != "" {
			t.Error("management cookie leaked on upgrade")
		}
		c, b, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\nSet-Cookie: happy_session=evil\r\nSet-Cookie: happy-login-intent=evil\r\n\r\n", acceptKey(r.Header.Get("Sec-WebSocket-Key")))
		b.Flush()
		for {
			header := make([]byte, 2)
			if _, e := io.ReadFull(b, header); e != nil {
				return
			}
			n := int(header[1] & 127)
			if n > 125 || header[1]&128 == 0 {
				return
			}
			mask := make([]byte, 4)
			if _, e = io.ReadFull(b, mask); e != nil {
				return
			}
			data := make([]byte, n)
			if _, e = io.ReadFull(b, data); e != nil {
				return
			}
			for i := range data {
				data[i] ^= mask[i%4]
			}
			payload := append([]byte("echo:"), data...)
			c.Write(append([]byte{0x81, byte(len(payload))}, payload...))
		}
	})
	var up *httptest.Server
	if secure {
		up = httptest.NewTLSServer(handler)
	} else {
		up = httptest.NewServer(handler)
	}
	t.Cleanup(up.Close)
	return up
}
func startWebSocket(t *testing.T, g *Gateway, target string, seconds int) (Spec, Plan) {
	t.Helper()
	s := Spec{Kind: "http", Name: "socket", Listen: freeAddress(t), Target: strings.TrimPrefix(target, "http://"), Enabled: true, WebSocket: true, WebSocketMaxSeconds: seconds}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "ws-start"); e != nil {
		t.Fatal(e)
	}
	return s, p
}
func dialWebSocket(t *testing.T, s Spec, origin, key string, authorities ...string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	c, e := net.DialTimeout("tcp", s.Listen, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	authority := s.Listen
	if len(authorities) > 0 {
		authority = authorities[0]
	}
	fmt.Fprintf(c, "GET /socket HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nOrigin: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nCookie: happy_session=secret; happy-login-intent=secret\r\nX-Happy-Session: private-context\r\n\r\n", authority, origin, key)
	b := bufio.NewReader(c)
	res, e := http.ReadResponse(b, nil)
	if e != nil {
		c.Close()
		t.Fatal(e)
	}
	return c, b, res
}
func assertWSClosed(t *testing.T, g *Gateway, c net.Conn, b *bufio.Reader) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, e := b.ReadByte()
	if e == nil {
		t.Fatal("tunnel did not close")
	}
	if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
		t.Fatal("tunnel remained open")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if len(g.connectionBudget) == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("admission slot remained occupied")
}
func TestWebSocketBidirectionalCookieIsolationAndDisable(t *testing.T) {
	up := websocketFixture(t)
	g := openTest(t)
	s, _ := startWebSocket(t, g, up.URL, 10)
	c, b, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	defer c.Close()
	if res.StatusCode != 101 {
		t.Fatal(res.Status)
	}
	for _, cookie := range res.Cookies() {
		if managementCookie(cookie.Name) {
			t.Fatal("reserved response cookie leaked")
		}
	}
	frame := []byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2}
	c.Write(frame)
	header := make([]byte, 2)
	io.ReadFull(b, header)
	data := make([]byte, int(header[1]&127))
	io.ReadFull(b, data)
	if string(data) != "echo:hi" {
		t.Fatal(string(data))
	}
	s.Enabled = false
	p, _ := g.Preview(owner, s)
	if _, e := g.Execute(owner, p.ID, "ws-stop"); e != nil {
		t.Fatal(e)
	}
	assertWSClosed(t, g, c, b)
}
func TestWebSocketOriginKeyLifetimeAndTargetChange(t *testing.T) {
	up := websocketFixture(t)
	g := openTest(t)
	s, _ := startWebSocket(t, g, up.URL, 1)
	for _, bad := range []struct{ origin, key string }{{"http://evil.invalid", wsKey}, {"http://" + s.Listen, "bad-key"}} {
		c, _, res := dialWebSocket(t, s, bad.origin, bad.key)
		c.Close()
		if res.StatusCode == 101 {
			t.Fatal("bad handshake accepted")
		}
	}
	c, b, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	if res.StatusCode != 101 {
		t.Fatal(res.Status)
	}
	assertWSClosed(t, g, c, b)
	c.Close()
	s.WebSocketMaxSeconds = 10
	p, _ := g.Preview(owner, s)
	g.Execute(owner, p.ID, "ws-extend")
	c, b, res = dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	defer c.Close()
	if res.StatusCode != 101 {
		t.Fatal(res.Status)
	}
	other := websocketFixture(t)
	s.Target = strings.TrimPrefix(other.URL, "http://")
	p, _ = g.Preview(owner, s)
	g.Execute(owner, p.ID, "ws-newtarget")
	assertWSClosed(t, g, c, b)
}

func TestWebSocketVerifiedTLSAndRestartRecovery(t *testing.T) {
	up := websocketFixtureProtocol(t, true)
	path := filepath.Join(t.TempDir(), "state.json")
	g, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { g.Close() }()
	s := Spec{Kind: "http", Name: "secure-socket", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "https://"), Enabled: true, UpstreamScheme: "https", TLSRootPEM: rootPEM(up), WebSocket: true, WebSocketMaxSeconds: 10}
	p, err := g.Preview(owner, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.Execute(owner, p.ID, "secure-ws-start"); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		c, b, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
		if res.StatusCode != 101 {
			c.Close()
			t.Fatal(res.Status)
		}
		if _, err = c.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2}); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 9)
		if _, err = io.ReadFull(b, reply); err != nil {
			t.Fatal(err)
		}
		if string(reply[2:]) != "echo:hi" {
			t.Fatal(string(reply))
		}
		g.Close()
		assertWSClosed(t, g, c, b)
		c.Close()
		if attempt == 0 {
			g, err = Open(path)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

type websocketTestHijacker struct {
	http.ResponseWriter
	conn  net.Conn
	calls int
}

func (w *websocketTestHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.calls++
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestWebSocketHijackThroughAuthWriterPreservesRevisionFence(t *testing.T) {
	for _, scenario := range []string{"active", "stale", "unsupported"} {
		t.Run(scenario, func(t *testing.T) {
			one, other := net.Pipe()
			defer one.Close()
			defer other.Close()
			handler := &forward{revision: 2}
			tunnel := &websocketTunnel{owner: handler, revision: 2}
			if scenario == "stale" {
				tunnel.revision = 1
			}
			recorder := httptest.NewRecorder()
			base := &websocketTestHijacker{ResponseWriter: recorder, conn: one}
			var wrapped http.ResponseWriter = businessAuthWriter{businessAuthWriter{base}}
			if scenario == "unsupported" {
				wrapped = businessAuthWriter{recorder}
			}
			w := &websocketWriter{ResponseWriter: wrapped, tunnel: tunnel}
			c, rw, e := w.Hijack()
			switch scenario {
			case "active":
				if e != nil || c != one || rw == nil || base.calls != 1 || tunnel.downstream != one {
					t.Fatalf("active wrapped upgrade did not retain own downstream: %v", e)
				}
				tunnel.Close()
			case "stale":
				if e == nil || e.Error() != "websocket_stale" || c != nil || rw != nil || base.calls != 1 || tunnel.downstream != nil {
					t.Fatalf("stale wrapped upgrade kept authority: %v", e)
				}
				_ = other.SetReadDeadline(time.Now().Add(time.Second))
				if n, e := other.Read(make([]byte, 1)); n != 0 || e != io.EOF {
					t.Fatalf("stale hijacked connection was not closed: %v", e)
				}
			case "unsupported":
				if e == nil || e.Error() != "hijack_unavailable" || c != nil || rw != nil || base.calls != 0 || tunnel.downstream != nil {
					t.Fatalf("unsupported upgrade kept authority: %v", e)
				}
			}
		})
	}
}

package core

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebSocketRejectsBadAcceptAndUnsolicited101(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, b, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		fmt.Fprint(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: invalid\r\n\r\n")
		b.Flush()
		io.Copy(io.Discard, c)
	}))
	defer up.Close()
	g := openTest(t)
	s, _ := startWebSocket(t, g, up.URL, 10)
	c, _, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
	if res.StatusCode != 502 {
		t.Fatal("bad Accept not rejected", res.Status)
	}
	res.Body.Close()
	c.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second}
	res, e := client.Get("http://" + s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != 502 {
		t.Fatal("unsolicited101 not rejected", res.Status)
	}
}
func TestPendingWebSocketHandshakeCannotSurvivePolicyChange(t *testing.T) {
	for _, action := range []string{"disable", "retarget"} {
		t.Run(action, func(t *testing.T) {
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				entered <- struct{}{}
				<-release
				c, b, e := w.(http.Hijacker).Hijack()
				if e != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Second))
				fmt.Fprintf(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", acceptKey(r.Header.Get("Sec-WebSocket-Key")))
				b.Flush()
				io.Copy(io.Discard, c)
			}))
			defer up.Close()
			defer close(release)
			g := openTest(t)
			s, _ := startWebSocket(t, g, up.URL, 10)
			c, e := net.Dial("tcp", s.Listen)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			fmt.Fprintf(c, "GET /socket HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", s.Listen, s.Listen, wsKey)
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("handshake not started")
			}
			if action == "disable" {
				s.Enabled = false
			} else {
				other := websocketFixture(t)
				s.Target = strings.TrimPrefix(other.URL, "http://")
			}
			p, e := g.Preview(owner, s)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.Execute(owner, p.ID, "change-pending"); e != nil {
				t.Fatal(e)
			}
			release <- struct{}{}
			res, e := http.ReadResponse(bufio.NewReader(c), nil)
			if e == nil && res.StatusCode == 101 {
				t.Fatal("obsolete handshake became active")
			}
			c.Close()
			deadline := time.Now().Add(time.Second)
			for len(g.connectionBudget) != 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if len(g.connectionBudget) != 0 {
				t.Fatal("pending handshake admission leaked")
			}
		})
	}
}
func TestWebSocketConcurrentAttachCloseIsLeakFree(t *testing.T) {
	for i := 0; i < 100; i++ {
		f := &forward{tunnels: map[*websocketTunnel]bool{}}
		u, up := net.Pipe()
		d, down := net.Pipe()
		scope := &websocketTunnel{owner: f, lifetime: time.Hour}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			if !scope.attachUpstream(u) {
				u.Close()
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			if !scope.attachDownstream(d) {
				d.Close()
			}
		}()
		go func() { defer wg.Done(); <-start; scope.Close() }()
		close(start)
		wg.Wait()
		scope.Close()
		for _, peer := range []net.Conn{up, down} {
			peer.SetReadDeadline(time.Now().Add(time.Second))
			b := make([]byte, 1)
			_, e := peer.Read(b)
			peer.Close()
			if e == nil {
				t.Fatal("side remained live")
			}
			if n, ok := e.(net.Error); ok && n.Timeout() {
				t.Fatal("side was not closed")
			}
		}
		f.mu.Lock()
		n := len(f.tunnels)
		f.mu.Unlock()
		if n != 0 {
			t.Fatal("scope leak")
		}
	}
}

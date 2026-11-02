package core

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPUpgradeIsExplicitlyUnavailableBeforeHijacking(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, b, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: audit\r\n\r\n")
		b.Flush()
		<-release
	}))
	defer up.Close()
	g := openTest(t)
	s := Spec{Kind: "http", Name: "upgrade", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	g.Execute(owner, p.ID, "upgrade-start")
	c, e := net.Dial("tcp", s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: audit\r\n\r\n", s.Listen)
	r, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	if r.StatusCode != http.StatusNotImplemented {
		t.Fatalf("upgrade must fail before any hijack: %s", r.Status)
	}
	r.Body.Close()
}
func TestCappedTCPPreservesHalfClose(t *testing.T) {
	up, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer up.Close()
	go func() {
		c, e := up.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("hello"))
		c.(*net.TCPConn).CloseWrite()
		io.Copy(io.Discard, c)
	}()
	f, e := newForward(Spec{Name: "half", Listen: freeAddress(t), Target: up.Addr().String(), Enabled: true}, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	f.start()
	c, e := net.Dial("tcp", f.l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	b, e := io.ReadAll(c)
	if e != nil || string(b) != "hello" {
		t.Fatalf("upstream half-close did not propagate: %q %v", b, e)
	}
}

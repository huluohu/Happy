package core

// Reconstructed from the exact recovered reviewer static_stream_test.go fixture.
// Uses only owned loopback sockets and immutable synthetic bytes.

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

type staticCountingWriter struct {
	http.ResponseWriter
	written int
}

func (w *staticCountingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.written += n
	return n, err
}
func (w *staticCountingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestStaticRoutingStopCancelsInFlightSnapshotWrite(t *testing.T) {
	h, e := newSharedHTTPListener("127.0.0.1:0", make(chan struct{}, 8))
	if e != nil {
		t.Fatal(e)
	}
	defer h.failed()
	// Bound only these owned synthetic sockets so a2MiB file remains in flight.
	h.server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if e := c.(*cappedConn).Conn.(*net.TCPConn).SetWriteBuffer(1024); e != nil {
			t.Error(e)
		}
		return ctx
	}
	s := Spec{Name: "stream", Kind: "static", Listen: h.listener.Addr().String(), Site: "stream", HTTPPathPrefix: "/site", HTTPStripPrefix: true, Enabled: true}
	f := &forward{spec: s, kind: "static", shared: h, conns: map[net.Conn]bool{}}
	f.l = &httpRuleListener{group: h, owner: f}
	data := bytes.Repeat([]byte("x"), 2<<20)
	f.server = f.staticHTTPServer(&siteSnapshot{files: map[string]siteAsset{"index.html": {data: data, mime: "text/html", etag: `"fixture"`}}})
	finished := make(chan struct{})
	handler := f.server.Handler
	var written int
	f.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		counted := &staticCountingWriter{ResponseWriter: w}
		handler.ServeHTTP(counted, r)
		written = counted.written
	})
	root := Spec{Name: "root", Kind: "http", Listen: s.Listen, Enabled: true}
	sibling := &forward{spec: root, kind: "http", shared: h, conns: map[net.Conn]bool{}}
	sibling.l = &httpRuleListener{group: h, owner: sibling}
	sibling.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "root") })}
	h.refs[f] = true
	h.refs[sibling] = true
	h.publish([]httpRoute{{spec: s, forward: f}, {spec: root, forward: sibling}})
	c, e := net.DialTCP("tcp", nil, h.listener.Addr().(*net.TCPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetReadBuffer(1024)
	io.WriteString(c, "GET /site/ HTTP/1.1\r\nHost: "+s.Listen+"\r\nConnection: close\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	res, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if e != nil {
		t.Fatal(e)
	}
	defer func() { c.Close(); res.Body.Close() }()
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	select {
	case <-finished:
		t.Fatal("fixture did not leave a blocked snapshot write")
	default:
	}
	f.close()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("static handler remained blocked after cancellation")
	}
	// A small TCP receive window can delay draining bytes already queued before
	// cancellation. Observe the real handler and accepted writes instead of making
	// client EOF timing stand in for server-side cancellation.
	if written >= len(data) {
		t.Fatal("stopped static completed its entire in-flight file")
	}
	if !h.healthy() {
		t.Fatal("per-rule stop closed unrelated sibling listener")
	}
}

package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

const grpcTestBound = 5 * time.Second

type grpcWireEvent struct {
	kind     string
	id       uint32
	data     []byte
	end      bool
	settings map[http2.SettingID]uint32
	window   uint32
	headers  http.Header
	err      error
}
type grpcWireClient struct {
	c      net.Conn
	f      *http2.Framer
	mu     sync.Mutex
	events chan grpcWireEvent
	done   chan struct{}
}

func grpcWireOpen(t *testing.T, addr string, window uint32) *grpcWireClient {
	t.Helper()
	c, e := net.Dial("tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	p := &grpcWireClient{c: c, f: http2.NewFramer(c, c), events: make(chan grpcWireEvent, 1024), done: make(chan struct{})}
	io.WriteString(c, http2.ClientPreface)
	p.f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: window})
	p.f.WriteWindowUpdate(0, 16<<20)
	go func() {
		defer close(p.done)
		defer close(p.events)
		dec := hpack.NewDecoder(4096, nil)
		for {
			fr, e := p.f.ReadFrame()
			if e != nil {
				p.events <- grpcWireEvent{err: e}
				return
			}
			ev := grpcWireEvent{}
			switch fr := fr.(type) {
			case *http2.SettingsFrame:
				if !fr.IsAck() {
					ev.kind = "settings"
					ev.settings = make(map[http2.SettingID]uint32)
					fr.ForeachSetting(func(s http2.Setting) error { ev.settings[s.ID] = s.Val; return nil })
					p.mu.Lock()
					p.f.WriteSettingsAck()
					p.mu.Unlock()
				}
			case *http2.WindowUpdateFrame:
				ev.kind = "window"
				ev.id = fr.StreamID
				ev.window = fr.Increment
			case *http2.RSTStreamFrame:
				ev.kind = "reset"
				ev.id = fr.StreamID
			case *http2.DataFrame:
				ev.kind = "data"
				ev.id = fr.StreamID
				ev.data = append([]byte(nil), fr.Data()...)
				ev.end = fr.StreamEnded()
			case *http2.HeadersFrame:
				ev.kind = "headers"
				ev.id = fr.StreamID
				ev.end = fr.StreamEnded()
				if !fr.HeadersEnded() {
					ev.err = fmt.Errorf("fixture expects single HEADERS block")
				} else {
					hs, err := dec.DecodeFull(fr.HeaderBlockFragment())
					ev.err = err
					ev.headers = make(http.Header)
					for _, h := range hs {
						ev.headers.Add(h.Name, h.Value)
					}
				}
			}
			select {
			case p.events <- ev:
			case <-time.After(grpcTestBound):
				return
			}
		}
	}()
	t.Cleanup(func() {
		c.Close()
		select {
		case <-p.done:
		case <-time.After(grpcTestBound):
			t.Error("wire reader not joined")
		}
	})
	return p
}
func (p *grpcWireClient) next(t *testing.T) grpcWireEvent {
	t.Helper()
	select {
	case e, ok := <-p.events:
		if !ok {
			t.Fatal("wire reader closed")
		}
		if e.err != nil {
			t.Fatal(e.err)
		}
		return e
	case <-time.After(grpcTestBound):
		t.Fatal("frame timeout")
	}
	return grpcWireEvent{}
}
func (p *grpcWireClient) headers(t *testing.T, id uint32, path string, end bool, extra ...hpack.HeaderField) {
	t.Helper()
	hs := []hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "http"}, {Name: ":authority", Value: p.c.RemoteAddr().String()}, {Name: ":path", Value: path}, {Name: "content-type", Value: "application/grpc"}, {Name: "te", Value: "trailers"}}
	hs = append(hs, extra...)
	b := grpcHPACK(hs)
	p.mu.Lock()
	e := p.f.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: b, EndHeaders: true, EndStream: end})
	p.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
}
func (p *grpcWireClient) data(t *testing.T, id uint32, b []byte, end bool) {
	t.Helper()
	p.mu.Lock()
	e := p.f.WriteData(id, end, b)
	p.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
}
func grpcHPACK(hs []hpack.HeaderField) []byte {
	var b bytes.Buffer
	enc := hpack.NewEncoder(&b)
	for _, h := range hs {
		enc.WriteField(h)
	}
	return b.Bytes()
}

// Replay/evidence peers drain to observed EOF; forced service-close peers use a separate terminal classifier.
type grpcRawResult struct {
	headers, messages int
	settings          map[http2.SettingID]uint32
	increment         uint32
	err               error
}

func grpcRawPeer(t *testing.T, serve func(net.Conn, *http2.Framer) *grpcRawResult) (string, string, <-chan *grpcRawResult) {
	t.Helper()
	cert, root := grpcTestCert(t, false)
	l, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan *grpcRawResult, 1)
	var mu sync.Mutex
	var conn net.Conn
	go func() {
		c, e := l.Accept()
		if e != nil {
			done <- &grpcRawResult{err: e}
			return
		}
		mu.Lock()
		conn = c
		mu.Unlock()
		defer c.Close()
		c.SetDeadline(time.Now().Add(grpcTestBound))
		b := make([]byte, len(http2.ClientPreface))
		if _, e = io.ReadFull(c, b); e != nil {
			done <- &grpcRawResult{err: e}
			return
		}
		done <- serve(c, http2.NewFramer(c, c))
	}()
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		if conn != nil {
			conn.Close()
		}
		mu.Unlock()
	})
	return l.Addr().String(), root, done
}
func grpcDrainResult(t *testing.T, done <-chan *grpcRawResult) *grpcRawResult {
	t.Helper()
	select {
	case r := <-done:
		if !errors.Is(r.err, io.EOF) && !errors.Is(r.err, io.ErrUnexpectedEOF) {
			t.Fatalf("peer drain did not observe EOF: %v", r.err)
		}
		return r
	case <-time.After(grpcTestBound):
		t.Fatal("peer not joined")
	}
	return nil
}
func grpcAwait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(grpcTestBound):
		t.Fatal("barrier timeout")
	}
}
func grpcCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), grpcTestBound)
	t.Cleanup(cancel)
	return ctx
}

// Forced service shutdown may reset a TCP connection with unread data. This is
// deliberately separate from grpcDrainResult's strict no-replay EOF evidence.
func grpcServiceClosePeerError(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)
}
func grpcServiceClosePeerResult(t *testing.T, done <-chan *grpcRawResult) *grpcRawResult {
	t.Helper()
	select {
	case r := <-done:
		if !grpcServiceClosePeerError(r.err) {
			t.Fatalf("service-close peer not terminated: %v", r.err)
		}
		return r
	case <-time.After(grpcTestBound):
		t.Fatal("service-close peer not joined")
	}
	return nil
}
func grpcZeroWindowClosePeer(t *testing.T) (string, string, <-chan *grpcRawResult, <-chan struct{}) {
	t.Helper()
	ready := make(chan struct{})
	target, root, done := grpcRawPeer(t, func(c net.Conn, f *http2.Framer) *grpcRawResult {
		result := &grpcRawResult{}
		if e := f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); e != nil {
			result.err = e
			return result
		}
		acknowledged, headers, announced := false, false, false
		for {
			fr, e := f.ReadFrame()
			if e != nil {
				result.err = e
				return result
			}
			switch x := fr.(type) {
			case *http2.SettingsFrame:
				if x.IsAck() {
					acknowledged = true
				} else if e = f.WriteSettingsAck(); e != nil {
					result.err = e
					return result
				}
			case *http2.HeadersFrame:
				headers = true
				result.headers++
			}
			// The peer has completed H2 setup, observed the application stream, and
			// received the ACK proving our zero stream window was applied. Test source
			// DATA is withheld until this barrier; a pre-dial pipe wait is not proof.
			if acknowledged && headers && !announced {
				announced = true
				close(ready)
			}
		}
	})
	return target, root, done, ready
}
func TestGRPCServiceClosePeerTerminationClasses(t *testing.T) {
	for _, e := range []error{io.EOF, io.ErrUnexpectedEOF, syscall.ECONNRESET, fmt.Errorf("wrapped: %w", syscall.ECONNRESET)} {
		if !grpcServiceClosePeerError(e) {
			t.Fatal("forced close class rejected", e)
		}
	}
	for _, e := range []error{nil, context.DeadlineExceeded, os.ErrDeadlineExceeded, syscall.ECONNREFUSED, errors.New("other failure")} {
		if grpcServiceClosePeerError(e) {
			t.Fatal("unrelated failure accepted", e)
		}
	}
}

package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const transferWireOrdinarySource = "a4718c9ccfc5ebcd792dd237a6eda64c60aa94ba"

// Only this isolated fixture's listener uses the adapter. The real server
// accepts *tls.Conn for TLS; neither product socket/TLS plumbing nor diagnostics
// receive the adapter's private fault knowledge. TLS 1.2 permits selecting the
// closing alert record by its public record content type without decrypting it.
type transferTailControl struct {
	mode                 string
	returned             atomic.Bool
	faults, accepted     atomic.Int32
	acceptedTLS          atomic.Bool
	pending, closed      chan struct{}
	pendingOnce, endOnce sync.Once
}

type transferTailListener struct {
	net.Listener
	control *transferTailControl
}

func (l transferTailListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.control.accepted.Add(1)
	return &transferTailConn{Conn: c, control: l.control, done: make(chan struct{})}, nil
}

type transferTailConn struct {
	net.Conn
	control *transferTailControl
	done    chan struct{}
	once    sync.Once
}

func (c *transferTailConn) Write(p []byte) (int, error) {
	control := c.control
	selected := control.returned.Load() && (control.mode == "final-flush" || control.mode == "held-final-flush" || control.mode == "close-notify" && len(p) >= 5 && p[0] == 21)
	if selected && control.faults.CompareAndSwap(0, 1) {
		control.pendingOnce.Do(func() { close(control.pending) })
		if control.mode == "held-final-flush" {
			// This is an explicitly held adapter write, not evidence of a full
			// kernel send buffer. The actual lease must close this exact socket.
			timer := time.NewTimer(8 * time.Second)
			defer timer.Stop()
			select {
			case <-c.done:
				return 0, net.ErrClosed
			case <-timer.C:
				return 0, errors.New("owned tail adapter safety deadline")
			}
		}
		return 0, errors.New("owned post-handler tail write fault")
	}
	return c.Conn.Write(p)
}

func (c *transferTailConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

type transferTailFixture struct {
	forward *forward
	control *transferTailControl
	address string
	secure  *tls.Config
}

// Construct the actual product proxy handler and real net/http server, but on
// our own listener. The outer handler marks only that the product handler has
// returned. The fault happens in net/http's subsequent final write, never in a
// replacement handler Flush. Hooks are composed before the only Serve call.
func newTransferTailFixture(t *testing.T, useTLS bool, mode string) *transferTailFixture {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Trailer", "X-Fixture-End")
		source := newTransferWireBody(r.Context(), transferWireBuffer, 0)
		defer source.Close()
		_, _ = io.CopyBuffer(w, source, make([]byte, transferWireBuffer))
		w.Header().Set("X-Fixture-End", "complete")
	}))
	t.Cleanup(up.Close)
	base, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	control := &transferTailControl{mode: mode, pending: make(chan struct{}), closed: make(chan struct{})}
	var listener net.Listener = transferTailListener{Listener: base, control: control}
	fixture := &transferTailFixture{control: control, address: base.Addr().String()}
	if useTLS {
		cert, key := frontendSyntheticMaterial(t)
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			base.Close()
			t.Fatal(err)
		}
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(cert) {
			base.Close()
			t.Fatal("owned tail root")
		}
		fixture.secure = &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	}
	policy := transferPolicy()
	if mode != "held-final-flush" {
		policy = *transferPolicyFixture()
	}
	spec := Spec{Name: "tail-wire", Kind: "http", Listen: fixture.address, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPTransfer: &policy}
	f := &forward{spec: spec, target: spec.Target, kind: "http", l: listener, conns: map[net.Conn]bool{}, tunnels: map[*websocketTunnel]bool{}}
	server, err := f.httpServer()
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	f.server, fixture.forward = server, f
	product := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		product.ServeHTTP(w, r)
		control.returned.Store(true)
	})
	server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		_, isTLS := c.(*tls.Conn)
		control.acceptedTLS.Store(isTLS)
		return ctx
	}
	server.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			control.endOnce.Do(func() { close(control.closed) })
		}
	}
	configureHTTPTransferConnections(server)
	assertHTTPTransferServerHooks(t, server)
	serveDone := make(chan struct{})
	go func() { defer close(serveDone); _ = server.Serve(listener) }()
	t.Cleanup(func() {
		f.close()
		select {
		case <-serveDone:
		case <-time.After(time.Second):
			t.Error("owned tail server did not stop")
		}
	})
	return fixture
}

func (f *transferTailFixture) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", f.address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		c.Close()
		t.Fatal(err)
	}
	if f.secure != nil {
		secure := tls.Client(c, f.secure.Clone())
		if err = secure.Handshake(); err != nil {
			c.Close()
			t.Fatal("owned validated tail TLS", err)
		}
		return secure
	}
	return c
}

func TestHTTPTransferWirePostHandlerFaults(t *testing.T) {
	for _, tc := range []struct {
		mode string
		tls  bool
	}{
		{"healthy-close", false}, {"healthy-close", true},
		{"final-flush", false}, {"final-flush", true}, {"close-notify", true},
	} {
		t.Run(fmt.Sprintf("%s-tls-%t", tc.mode, tc.tls), func(t *testing.T) {
			f := newTransferTailFixture(t, tc.tls, tc.mode)
			c := f.dial(t)
			defer c.Close()
			if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", f.address); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal("tail headers were not received", err)
			}
			d := transferWireRead(response.Body, transferWireBuffer)
			response.Body.Close()
			if d.Bytes != transferWireBuffer || d.SHA256 != transferWireExpected(transferWireBuffer) || response.StatusCode != 200 || len(response.TransferEncoding) != 1 || response.TransferEncoding[0] != "chunked" {
				t.Fatal("tail fixture body/header vector incomplete")
			}
			if tc.mode == "final-flush" {
				if d.Err == nil || response.Trailer.Get("X-Fixture-End") != "" {
					t.Fatalf("post-handler chunk/trailer truncation not established: error=%T", d.Err)
				}
			} else if d.Err != nil || response.Trailer.Get("X-Fixture-End") != "complete" {
				t.Fatalf("HTTP response did not finish before closing: error=%T", d.Err)
			}
			select {
			case <-f.control.closed:
			case <-time.After(2 * time.Second):
				t.Fatal("tail connection did not reach Closed")
			}
			wantFaults := int32(1)
			if tc.mode == "healthy-close" {
				wantFaults = 0
			}
			if !f.control.returned.Load() || f.control.faults.Load() != wantFaults || f.control.accepted.Load() != 1 || f.control.acceptedTLS.Load() != tc.tls {
				t.Fatal("fault phase or actual accepted connection type was not established")
			}
			diagnostic := boundedWaitDiagnostic(t, f.forward, "http_transfer_completion_unverified")
			if diagnostic.Responses != 1 || diagnostic.Failures != 0 || diagnostic.Rejected != 0 {
				t.Fatal("fixture-only tail knowledge changed product counters", diagnostic)
			}
			f.forward.mu.Lock()
			remaining := len(f.forward.httpTransfers)
			f.forward.mu.Unlock()
			if remaining != 0 {
				t.Fatal("Closed retained a lease")
			}
			t.Logf("sourceID=%s mode=%s acceptedTLS=%t bodyBytes=%d bodySHA256=%s trailerComplete=%t bodyError=%T faultsAfterHandler=%d diagnostic=%s responses=%d failures=%d leases=%d", transferWireOrdinarySource, tc.mode, tc.tls, d.Bytes, d.SHA256, response.Trailer.Get("X-Fixture-End") == "complete", d.Err, f.control.faults.Load(), diagnostic.Code, diagnostic.Responses, diagnostic.Failures, remaining)
		})
	}
}

// This proves the actual lease deadline still cancels an explicitly held real
// final flush in the owned adapter. It does not claim kernel-buffer saturation
// or the separate runtime/session revocation cases.
func TestHTTPTransferWireHeldTailDeadline(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls-%t", useTLS), func(t *testing.T) {
			f := newTransferTailFixture(t, useTLS, "held-final-flush")
			c := f.dial(t)
			defer c.Close()
			start := time.Now()
			if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", f.address); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal(err)
			}
			d := transferWireRead(response.Body, transferWireBuffer)
			response.Body.Close()
			elapsed := time.Since(start)
			if elapsed < 4500*time.Millisecond || elapsed > 7*time.Second || d.Err == nil || d.Bytes != transferWireBuffer || f.control.faults.Load() != 1 || !f.control.returned.Load() {
				t.Fatalf("held post-handler flush deadline missing: elapsed=%s error=%T", elapsed, d.Err)
			}
			diagnostic := boundedWaitDiagnostic(t, f.forward, "http_transfer_total_timeout")
			if diagnostic.Failures != 1 || diagnostic.Responses != 1 {
				t.Fatal(diagnostic)
			}
			t.Logf("sourceID=%s acceptedTLS=%t heldAdapterFinalFlush=true physicalBufferSaturation=false elapsed=%s diagnostic=%s responses=%d failures=%d", transferWireOrdinarySource, useTLS, elapsed, diagnostic.Code, diagnostic.Responses, diagnostic.Failures)
		})
	}
}

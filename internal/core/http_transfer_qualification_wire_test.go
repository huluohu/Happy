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
	"net/url"
	"testing"
	"time"
)

// The peer owns its TCP receive buffer. Product sockets/hooks/timeouts are not
// modified. For slow-reader, keep the peer buffer below the 32 MiB response,
// but large enough to drain data queued before close. A 1 KiB buffer can pin Linux's TCP
// window clamp even after SetReadBuffer increases it, delaying FIN beyond the
// client deadline despite the accepted descriptor already being closed.
// The slow-reader case exercises active-handler backpressure, not a claim of
// sustained post-handler kernel-buffer saturation.
func transferWireRaw(t *testing.T, f *transferWireFixture, readBuffer int) net.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp4", f.spec.Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		if err = tcp.SetReadBuffer(readBuffer); err != nil {
			raw.Close()
			t.Fatal(err)
		}
	}
	if err = raw.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if f.tlsConfig != nil {
		secure := tls.Client(raw, f.tlsConfig.Clone())
		if err = secure.Handshake(); err != nil {
			raw.Close()
			t.Fatal(err)
		}
		return secure
	}
	return raw
}

// Inspect the owned descriptor without reading from it or changing any product
// socket option/deadline. endDone is a lease barrier; a queued FIN is not proof
// of an open descriptor, and opening the peer's drain must not rescue a writer.
func transferWireAssertSocketClosed(t *testing.T, c net.Conn) {
	t.Helper()
	for {
		switch raw := c.(type) {
		case *tls.Conn:
			c = raw.NetConn()
		case *frontendPrefixConn:
			c = raw.Conn
		case *cappedConn:
			c = raw.Conn
		case *net.TCPConn:
			descriptor, err := raw.SyscallConn()
			if err == nil {
				err = descriptor.Control(func(uintptr) {})
			}
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("accepted socket is not closed before peer drain: %v", err)
			}
			return
		default:
			t.Fatalf("unexpected owned accepted socket type %T", c)
		}
	}
}

func TestHTTPTransferWireFlowTermination(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		for _, mode := range []string{"stalled-response", "slow-reader", "transport-disconnect"} {
			t.Run(fmt.Sprintf("%s-tls-%t", mode, useTLS), func(t *testing.T) {
				tc := transferWireCases()[0]
				tc.frontendTLS = useTLS
				size := int64(64 << 10)
				path := "/stall"
				readBuffer := 1024
				if mode == "slow-reader" {
					size = transferWireBytes
					path = "/download"
					readBuffer = 1 << 20
				}
				if mode == "transport-disconnect" {
					path = "/disconnect"
				}
				policy := HTTPTransferPolicy{Version: "bounded-v1", TotalSeconds: 5, UploadSeconds: 5, ResponseHeaderSeconds: 1}
				f := newTransferWireFixture(t, tc, &policy, size, 0)
				c := transferWireRaw(t, f, readBuffer)
				defer c.Close()
				reader := bufio.NewReader(c)
				start := time.Now()
				if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, f.spec.HTTPHost); err != nil {
					t.Fatal(err)
				}
				response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
				owner := transferKeepOwner(t, f.gateway, f.spec.Name)
				if mode == "transport-disconnect" {
					if response != nil {
						_, _ = io.CopyBuffer(io.Discard, io.LimitReader(response.Body, transferWireBuffer), make([]byte, transferWireBuffer))
						response.Body.Close()
						if response.StatusCode != 502 {
							t.Fatal("disconnect did not yield gateway failure", response.StatusCode)
						}
					}
					d := boundedWaitDiagnostic(t, owner, "upstream_unavailable")
					if time.Since(start) > 2500*time.Millisecond || d.Failures != 1 || f.downloads.Load() != 1 {
						t.Fatal("disconnect replay/deadline/counter", d.Code, d.Failures, f.downloads.Load())
					}
					t.Logf("sourceID=%s mode=%s acceptedTLS=%t elapsed=%s diagnostic=%s responses=%d failures=%d dispatches=1", transferWireOrdinarySource, mode, useTLS, time.Since(start), d.Code, d.Responses, d.Failures)
					return
				}
				if err != nil || response.StatusCode != 200 {
					t.Fatalf("response not admitted: error=%T", err)
				}
				lease := transferKeepActiveLease(t, owner)
				if _, actualTLS := lease.connection.conn.(*tls.Conn); actualTLS != useTLS {
					t.Fatal("actual accepted TLS type changed")
				}
				if mode == "slow-reader" {
					// Do not consume the body until the actual total deadline has closed the
					// accepted socket. This is bounded finite-payload active backpressure.
					select {
					case <-lease.endDone:
					case <-time.After(7 * time.Second):
						t.Fatal("slow reader did not terminate")
					}
					transferWireAssertSocketClosed(t, lease.connection.conn)
					lease.connection.mu.Lock()
					completed := lease.handlerCompleted
					lease.connection.mu.Unlock()
					if completed {
						t.Fatal("slow reader did not retain active-handler backpressure")
					}
				}
				got := transferWireRead(response.Body, size)
				response.Body.Close()
				elapsed := time.Since(start)
				transferAwaitEnded(t, lease)
				d := boundedWaitDiagnostic(t, owner, "http_transfer_total_timeout")
				var timeout net.Error
				if got.Err == nil || errors.As(got.Err, &timeout) && timeout.Timeout() || got.Bytes >= size || got.SHA256 != transferWireExpected(got.Bytes) || elapsed < 4500*time.Millisecond || elapsed > 8*time.Second || d.Failures != 1 || d.Responses != 1 || f.downloads.Load() != 1 {
					t.Fatalf("flow termination incomplete: bytes=%d elapsed=%s error=%T diagnostic=%s responses=%d failures=%d", got.Bytes, elapsed, got.Err, d.Code, d.Responses, d.Failures)
				}
				// A timed-out accepted connection must not serve a second request.
				_, _ = fmt.Fprintf(c, "GET /download HTTP/1.1\r\nHost: %s\r\n\r\n", f.spec.HTTPHost)
				again, readErr := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
				if again != nil {
					again.Body.Close()
				}
				if readErr == nil || errors.As(readErr, &timeout) && timeout.Timeout() || f.downloads.Load() != 1 {
					t.Fatal("aborted connection was reusable or only client deadline ended it")
				}
				if after := owner.httpDiagnostics(); after.Code != d.Code || after.Failures != 1 || after.Responses != 1 {
					t.Fatal("Closed downgraded or recounted the known timeout")
				}
				t.Logf("sourceID=%s mode=%s acceptedTLS=%t elapsed=%s drainElapsed=%s receivedBytes=%d SHA256=%s diagnostic=%s responses=%d failures=%d dispatches=1 abortNotReusable=true physicalFinalTailClaim=false", transferWireOrdinarySource, mode, useTLS, elapsed, got.Elapsed, got.Bytes, got.SHA256, d.Code, d.Responses, d.Failures)
			})
		}
	}
}

// Reuse the reviewed Gateway's actual session-authenticated shared proxy, but
// serve it on an additional owned loopback listener whose below-TLS adapter
// controls only its post-handler tail. The accepted connection stays *tls.Conn.
func transferWireAuthorityTail(t *testing.T, f *forward, authority, cookie string) (*transferTailControl, *httpTransferLease, net.Conn) {
	t.Helper()
	control := &transferTailControl{mode: "held-final-flush", pending: make(chan struct{}), closed: make(chan struct{})}
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	public, key := frontendNamedMaterial(t, "business.test")
	pair, err := tls.X509KeyPair(public, key)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(public) {
		raw.Close()
		t.Fatal("owned tail root")
	}
	listener := tls.NewListener(transferTailListener{Listener: raw, control: control}, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.shared.ServeHTTP(w, r); control.returned.Store(true) })
	server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		_, ok := c.(*tls.Conn)
		control.acceptedTLS.Store(ok)
		return ctx
	}
	server.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			control.endOnce.Do(func() { close(control.closed) })
		}
	}
	configureHTTPTransferConnections(server)
	assertHTTPTransferServerHooks(t, server)
	served := make(chan struct{})
	go func() { defer close(served); _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Close()
		listener.Close()
		select {
		case <-served:
		case <-time.After(time.Second):
			t.Error("owned authority listener did not stop")
		}
	})
	socket, err := net.DialTimeout("tcp4", raw.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	socket.SetDeadline(time.Now().Add(8 * time.Second))
	peer := tls.Client(socket, &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err = peer.Handshake(); err != nil {
		socket.Close()
		t.Fatal(err)
	}
	if _, err = fmt.Fprintf(peer, "GET /tail HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\nConnection: close\r\n\r\n", authority, cookie); err != nil {
		peer.Close()
		t.Fatal(err)
	}
	select {
	case <-control.pending:
	case <-time.After(2 * time.Second):
		peer.Close()
		t.Fatal("actual post-handler write did not block")
	}
	lease := transferKeepActiveLease(t, f)
	lease.connection.mu.Lock()
	finishing := lease.handlerCompleted && !lease.requestActive && lease.reason == ""
	_, actualTLS := lease.connection.conn.(*tls.Conn)
	lease.connection.mu.Unlock()
	if !finishing || !actualTLS || !control.returned.Load() || !control.acceptedTLS.Load() {
		peer.Close()
		t.Fatal("owned TCP/TLS tail phase or type not established")
	}
	return control, lease, peer
}

func TestHTTPTransferWireTailAndRevocation(t *testing.T) {
	for _, action := range []string{"logout", "stop", "invalidate"} {
		t.Run(action, func(t *testing.T) {
			g, p, f, b, client, authority := transferAuthFixture(t)
			path, form := transferNativeForm(t, client, authority, "login")
			form.Set("username", "visitor")
			form.Set("password", "correct horse synthetic business password")
			transferNativePost(t, client, authority, path, form)
			u, _ := url.Parse("https://" + authority + "/")
			cookies := client.Jar.Cookies(u)
			if len(cookies) != 1 {
				t.Fatal("owned session missing")
			}
			b.mu.Lock()
			var session *businessAuthSession
			for _, s := range b.sessions {
				session = s
			}
			expires, timer := session.expires, session.timer
			b.mu.Unlock()
			control, lease, peer := transferWireAuthorityTail(t, f, authority, cookies[0].String())
			defer peer.Close()
			transferStillLive(t, lease)
			b.mu.Lock()
			unchanged := session.expires == expires && session.timer == timer
			b.mu.Unlock()
			if !unchanged {
				t.Fatal("tail renewed business session")
			}
			start := time.Now()
			switch action {
			case "logout":
				path, form = transferNativeForm(t, client, authority, "session")
				transferNativePost(t, client, authority, path, form)
			case "stop":
				s := copySpec(f.spec)
				s.Enabled = false
				applyShared(t, g, p, s, "wire-tail-stop")
			case "invalidate":
				f.invalidateHTTPRequests()
			}
			transferAwaitEnded(t, lease)
			select {
			case <-control.closed:
			case <-time.After(time.Second):
				t.Fatal("actual tail socket did not reach Closed")
			}
			d := boundedWaitDiagnostic(t, f, "http_transfer_unavailable")
			var one [1]byte
			_, readErr := peer.Read(one[:])
			var timeout net.Error
			if readErr == nil || errors.As(readErr, &timeout) && timeout.Timeout() || d.Failures != 1 || d.Responses != 1 || control.faults.Load() != 1 || time.Since(start) > 2*time.Second {
				t.Fatalf("revocation did not own actual final write: error=%T diagnostic=%s responses=%d failures=%d", readErr, d.Code, d.Responses, d.Failures)
			}
			// Old callbacks cannot affect a different accepted connection/session.
			lease.Abort("http_transfer_total_timeout")
			res, err := client.Get("https://" + authority + "/sibling/ok")
			if err != nil {
				t.Fatal(err)
			}
			got := transferWireRead(res.Body, transferWireBuffer)
			res.Body.Close()
			if res.StatusCode != 200 || got.Err != nil || got.Bytes != 13 {
				t.Fatal("independent sibling lost authority")
			}
			if action == "logout" {
				path, form = transferNativeForm(t, client, authority, "login")
				form.Set("username", "visitor")
				form.Set("password", "correct horse synthetic business password")
				transferNativePost(t, client, authority, path, form)
				res, err = client.Get("https://" + authority + "/tail")
				if err != nil {
					t.Fatal(err)
				}
				got = transferWireRead(res.Body, transferWireBuffer)
				res.Body.Close()
				if res.StatusCode != 200 || got.Err != nil || got.Bytes != 13 {
					t.Fatal("new business session affected by old tail")
				}
			}
			t.Logf("sourceID=%s action=%s acceptedTLS=true actualTCP=true handlerReturned=true controlledAdapterFinalWrite=true physicalKernelSaturation=false elapsed=%s diagnostic=%s responses=%d failures=%d registryDrained=true siblingHealthy=true", transferWireOrdinarySource, action, time.Since(start), d.Code, d.Responses, d.Failures)
		})
	}
}

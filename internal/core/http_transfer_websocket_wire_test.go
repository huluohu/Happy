package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Two bounded frame exchanges exercise the existing websocket tunnel, rather
// than retaining a fixture's shorter five-second default socket deadline.
func transferWireEcho(t *testing.T, c net.Conn, b *bufio.Reader) {
	t.Helper()
	if _, err := c.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2}); err != nil {
		t.Fatal("owned websocket write", err)
	}
	var reply [9]byte
	if _, err := io.ReadFull(b, reply[:]); err != nil {
		t.Fatal("owned websocket read", err)
	}
	if reply[0] != 0x81 || reply[1] != 7 || string(reply[2:]) != "echo:hi" {
		t.Fatal("owned websocket vector mismatch")
	}
}

func TestHTTPTransferWireWebSocketIsolation(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls-%t-pool-%t", secure, secure), func(t *testing.T) {
			var upgrades, ordinary, probes atomic.Int32
			var stallProbes, probeLeak atomic.Bool
			probeElapsed := make(chan time.Duration, 8)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead && r.URL.Path == "/health" {
					probes.Add(1)
					if r.ContentLength > 0 || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Happy-Fixture-Source") != "" {
						probeLeak.Store(true)
					}
					if stallProbes.Load() {
						start := time.Now()
						select {
						case <-r.Context().Done():
						case <-time.After(2 * time.Second):
						}
						select {
						case probeElapsed <- time.Since(start):
						default:
						}
						return
					}
					w.WriteHeader(200)
					return
				}
				if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
					upgrades.Add(1)
					c, b, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(12 * time.Second))
					_, _ = fmt.Fprintf(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", acceptKey(r.Header.Get("Sec-WebSocket-Key")))
					if b.Flush() != nil {
						return
					}
					for exchange := 0; exchange < 2; exchange++ {
						var header [2]byte
						var mask [4]byte
						var data [125]byte
						if _, err = io.ReadFull(b, header[:]); err != nil {
							return
						}
						n := int(header[1] & 127)
						if n > 125 || header[1]&128 == 0 {
							return
						}
						if _, err = io.ReadFull(b, mask[:]); err != nil {
							return
						}
						if _, err = io.ReadFull(b, data[:n]); err != nil {
							return
						}
						for i := 0; i < n; i++ {
							data[i] ^= mask[i%4]
						}
						if n != 2 || data[0] != 'h' || data[1] != 'i' {
							return
						}
						if _, err = c.Write([]byte{0x81, 7, 'e', 'c', 'h', 'o', ':', 'h', 'i'}); err != nil {
							return
						}
					}
					_, _ = io.CopyBuffer(io.Discard, io.LimitReader(b, transferWireBuffer), make([]byte, transferWireBuffer))
					return
				}
				if r.URL.Path == "/stall" {
					ordinary.Add(1)
					w.Header().Set("Content-Length", "65536")
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte{0})
					w.(http.Flusher).Flush()
					select {
					case <-r.Context().Done():
					case <-time.After(10 * time.Second):
					}
					return
				}
				_, _ = io.WriteString(w, "ok")
			})
			count := 1
			if secure {
				count = 2
			}
			peers := make([]*httptest.Server, 0, count)
			for i := 0; i < count; i++ {
				up := httptest.NewUnstartedServer(handler)
				up.Config.ReadHeaderTimeout = 2 * time.Second
				up.Config.ReadTimeout = 12 * time.Second
				up.Config.WriteTimeout = 12 * time.Second
				up.Config.IdleTimeout = 2 * time.Second
				if secure {
					cert, key := frontendSyntheticMaterial(t)
					pair, err := tls.X509KeyPair(cert, key)
					if err != nil {
						t.Fatal(err)
					}
					up.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
					up.StartTLS()
				} else {
					up.Start()
				}
				peers = append(peers, up)
				t.Cleanup(func() { up.CloseClientConnections(); up.Close() })
			}
			g, p, _ := accessGateway(t)
			spec := sharedSpec(t, "wire-ws", freeAddress(t), "business.test", peers[0].Listener.Addr().String(), "")
			spec.WebSocket = true
			spec.WebSocketMaxSeconds = 8
			spec.HTTPTransfer = &HTTPTransferPolicy{Version: "bounded-v1", TotalSeconds: 5, UploadSeconds: 1, ResponseHeaderSeconds: 1}
			if secure {
				spec.UpstreamScheme = "https"
				spec.TLSServerName = "business.test"
				for _, up := range peers {
					spec.TLSRootPEM += rootPEM(up)
				}
				spec.BackendPool = &BackendPoolPolicy{Mode: "round-robin", HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 100, Targets: []BackendTarget{{Target: peers[1].Listener.Addr().String(), TLSServerName: "business.test"}}}
			}
			var cert, key []byte
			var clientTLS *tls.Config
			if secure {
				cert, key = frontendSyntheticMaterial(t)
				plan, err := g.PreviewPublicCertificate(p, "server-cert", string(cert), true)
				if err != nil {
					t.Fatal(err)
				}
				job, err := g.Execute(p, plan.ID, "wire-ws-cert")
				if err != nil || job.Status != "succeeded" {
					t.Fatal("owned websocket certificate")
				}
			}
			applyShared(t, g, p, spec, "wire-ws-start")
			if secure {
				frontendApprove(t, g, p, spec, key)
				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(cert) {
					t.Fatal("owned websocket root")
				}
				clientTLS = &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
			}
			sibling := copySpec(spec)
			sibling.Name = "wire-ws-sibling"
			sibling.HTTPPathPrefix = "/sibling"
			sibling.HTTPStripPrefix = true
			sibling.WebSocket = false
			sibling.WebSocketMaxSeconds = 0
			sibling.HTTPTransfer = nil
			sibling.BackendPool = nil
			applyShared(t, g, p, sibling, "wire-ws-sibling-start")
			if secure {
				deadline := time.Now().Add(4 * time.Second)
				ready := false
				for time.Now().Before(deadline) {
					state, err := g.Snapshot(p)
					if err != nil {
						t.Fatal(err)
					}
					view := state.HTTPDiagnostics[spec.Name].BackendPool
					if view != nil && len(view.Members) == 2 && view.Members[0].Code == "healthy" && view.Members[1].Code == "healthy" {
						ready = true
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if !ready {
					t.Fatal("owned websocket pool did not become healthy")
				}
			}
			c, err := net.DialTimeout("tcp4", spec.Listen, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(11 * time.Second))
			scheme := "http"
			if secure {
				scheme = "https"
				tc := tls.Client(c, clientTLS.Clone())
				if err = tc.Handshake(); err != nil {
					t.Fatal(err)
				}
				c = tc
			}
			b := bufio.NewReader(c)
			if _, err = fmt.Fprintf(c, "GET /socket HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nOrigin: %s://%s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nX-Happy-Fixture-Source: %s\r\n\r\n", spec.HTTPHost, scheme, spec.HTTPHost, wsKey, transferWireOrdinarySource); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(b, &http.Request{Method: http.MethodGet})
			if err != nil || response.StatusCode != 101 {
				t.Fatalf("owned upgrade failed: error=%T", err)
			}
			start := time.Now()
			transferWireEcho(t, c, b)
			owner := transferKeepOwner(t, g, spec.Name)
			base := owner.httpDiagnostics()
			owner.mu.Lock()
			upgradeOnly := len(owner.tunnels) == 1 && len(owner.httpTransfers) == 0
			owner.mu.Unlock()
			if !upgradeOnly || base.Responses != 1 || base.Failures != 0 {
				t.Fatal("upgrade acquired an ordinary lease or did not count its existing 101 response")
			}
			transport := &http.Transport{Proxy: nil, TLSClientConfig: clientTLS, TLSHandshakeTimeout: time.Second, ForceAttemptHTTP2: false, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", spec.Listen)
			}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 9 * time.Second}
			res, err := client.Get(scheme + "://" + spec.HTTPHost + "/stall")
			if err != nil || res.StatusCode != 200 {
				t.Fatal("ordinary sibling did not start")
			}
			stallProbes.Store(true)
			got := transferWireRead(res.Body, 64<<10)
			res.Body.Close()
			if got.Err == nil || got.Bytes != 1 || time.Since(start) < 4500*time.Millisecond || time.Since(start) > 7*time.Second {
				t.Fatal("ordinary transfer did not end on its independent five-second budget")
			}
			// The existing HTTP response counter includes the successful 101 as well
			// as the ordinary 200. Its value must remain stable after WS closes.
			known := boundedWaitDiagnostic(t, owner, "http_transfer_total_timeout")
			if known.Responses != base.Responses+1 || known.Failures != 1 {
				t.Fatal("ordinary response/timeout accounting changed")
			}
			delay := time.Until(start.Add(6 * time.Second))
			if delay > 0 {
				timer := time.NewTimer(delay)
				<-timer.C
			}
			transferWireEcho(t, c, b)
			sixElapsed := time.Since(start)
			siblingResponse, err := client.Get(scheme + "://" + spec.HTTPHost + "/sibling/quick")
			if err != nil {
				t.Fatal("independent HTTP sibling stopped", err)
			}
			siblingBody := transferWireRead(siblingResponse.Body, 32)
			siblingResponse.Body.Close()
			if siblingResponse.StatusCode != 200 || siblingBody.Err != nil || siblingBody.Bytes != 2 {
				t.Fatal("independent HTTP sibling unhealthy")
			}
			var probeTime time.Duration
			if secure {
				select {
				case probeTime = <-probeElapsed:
				default:
					t.Fatal("bounded unhealthy probe was not observed")
				}
				if probeTime < 50*time.Millisecond || probeTime > 800*time.Millisecond || probes.Load() < 3 || probeLeak.Load() {
					t.Fatal("probe inherited ordinary budget or business data")
				}
			}
			_, err = b.ReadByte()
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("websocket did not close at its explicit lifetime")
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatal("only the client deadline ended websocket")
			}
			if elapsed < 7500*time.Millisecond || elapsed > 10*time.Second || upgrades.Load() != 1 || ordinary.Load() != 1 {
				t.Fatal("wrong websocket lifetime or replay/migration")
			}
			deadline := time.Now().Add(time.Second)
			drained := false
			for time.Now().Before(deadline) {
				owner.mu.Lock()
				drained = len(owner.tunnels) == 0 && len(owner.httpTransfers) == 0
				owner.mu.Unlock()
				if drained {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if !drained {
				t.Fatal("websocket/ordinary registry retained")
			}
			d := owner.httpDiagnostics()
			if d.Code != known.Code || d.Failures != known.Failures || d.Responses != known.Responses {
				t.Fatal("websocket polluted ordinary transfer diagnostics", d.Code, d.Failures, d.Responses)
			}
			t.Logf("sourceID=%s frontendTLS=%t upstreamTLS=%t pool=%t ordinaryTotal=5s websocketAlive=%s websocketLifetime=8s actualClose=%s upgradeDispatches=1 ordinaryDispatches=1 siblingHealthy=true probeElapsed=%s registryDrained=true", transferWireOrdinarySource, secure, secure, secure, sixElapsed, elapsed, probeTime)
		})
	}
}

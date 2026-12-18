package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// These peers are owned loopback endpoints. Removing ordinary-only transport
// selection, the lease admission, EOF guard or attributed completion publishing
// must change an observable wire outcome below.
func boundedProxyFixture(t *testing.T, target string, pool bool, configure func(*Spec), beforeServe ...func(*forward)) *forward {
	t.Helper()
	p := transferPolicy()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	s := Spec{Kind: "http", Name: "bounded-wire", Listen: listener.Addr().String(), Target: target, HTTPTransfer: &p}
	if pool {
		secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodHead {
				t.Error("request retried across pool members")
			}
		}))
		t.Cleanup(secondary.Close)
		s.BackendPool = &BackendPoolPolicy{Mode: "priority", HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 100, Targets: []BackendTarget{{Target: strings.TrimPrefix(secondary.URL, "http://")}}}
	}
	if configure != nil {
		configure(&s)
	}
	if s.Listen != listener.Addr().String() {
		t.Fatal("fixture cannot replace its owned listener address")
	}
	f, err := newForwardOnListener(copySpec(s), make(chan struct{}, 64), listener)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	// Health is exercised through the real probe, but no background probe races
	// with a test deliberately changing selection. Serve still uses actual hooks.
	if f.backendPool != nil {
		for _, m := range f.backendPool.members {
			f.backendPool.probeMember(m)
		}
	}
	for _, configure := range beforeServe {
		configure(f)
	}
	go f.server.Serve(f.l)
	return f
}
func boundedClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 3 * time.Second}
}
func boundedWaitDiagnostic(t *testing.T, f *forward, code string) HTTPDiagnostic {
	t.Helper()
	end := time.Now().Add(2 * time.Second)
	for time.Now().Before(end) {
		d := f.httpDiagnostics()
		if d.Code == code {
			return d
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("diagnostic = %+v, want %s", f.httpDiagnostics(), code)
	return HTTPDiagnostic{}
}
func boundedRequest(t *testing.T, f *forward, path string) (int, string, error) {
	t.Helper()
	r, e := boundedClient(t).Get("http://" + f.address() + path)
	if e != nil {
		return 0, "", e
	}
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	return r.StatusCode, string(b), e
}

func TestHTTPTransferTransportSinglePool(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(fmt.Sprintf("header budget pool=%v", pool), func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "HEAD" {
					return
				}
				select {
				case <-time.After(1300 * time.Millisecond):
					io.WriteString(w, "late")
				case <-r.Context().Done():
				}
			}))
			defer up.Close()
			f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), pool, nil)
			status, _, _ := boundedRequest(t, f, "/")
			if status == 200 {
				t.Error("ordinary transfer ignored the one-second response-header policy")
			}
			d := boundedWaitDiagnostic(t, f, "upstream_timeout")
			if d.Responses != 0 || d.Failures != 1 {
				t.Fatal(d)
			}
		})
		t.Run(fmt.Sprintf("new upstream socket each request pool=%v", pool), func(t *testing.T) {
			var connections atomic.Int32
			up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
			up.Config.ConnState = func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					connections.Add(1)
				}
			}
			up.Start()
			defer up.Close()
			f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), pool, nil)
			before := connections.Load()
			for i := 0; i < 2; i++ {
				if status, body, e := boundedRequest(t, f, "/"); e != nil || status != 200 || body != "ok" {
					t.Fatal(status, body, e)
				}
			}
			if n := connections.Load() - before; n != 2 {
				t.Fatalf("two ordinary requests opened %d upstream sockets, want 2", n)
			}
		})
	}
	t.Run("websocket retains old header budget and no transfer lease", func(t *testing.T) {
		echo := websocketFixture(t)
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(1200 * time.Millisecond)
			echo.Config.Handler.ServeHTTP(w, r)
		}))
		defer up.Close()
		f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, func(s *Spec) { s.WebSocket = true })
		s := f.spec
		s.Listen = f.address()
		c, b, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
		defer c.Close()
		if res.StatusCode != 101 {
			t.Fatal(res.Status)
		}
		wildcardEcho(t, c, b)
		f.mu.Lock()
		n := len(f.httpTransfers)
		f.mu.Unlock()
		if n != 0 {
			t.Fatal("websocket acquired ordinary transfer lease")
		}
	})
	t.Run("probe retains independent short budget", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(250 * time.Millisecond):
			case <-r.Context().Done():
			}
		}))
		defer up.Close()
		f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), true, nil)
		if f.backendPool.members[0].view.Load().Code != "unhealthy" {
			t.Fatal("probe inherited ordinary transfer budget")
		}
		if f.httpDiagnostics().Requests != 0 {
			t.Fatal("probe counted as business transfer")
		}
	})
}

func TestHTTPTransferNoReplay(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, method := range []string{"GET", "POST"} {
			for _, afterHeaders := range []bool{false, true} {
				t.Run(fmt.Sprintf("pool=%v %s afterHeaders=%v", pool, method, afterHeaders), func(t *testing.T) {
					var dispatches atomic.Int32
					up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method == "HEAD" {
							return
						}
						io.Copy(io.Discard, r.Body)
						if r.URL.Path == "/warm" {
							io.WriteString(w, "warm")
							return
						}
						dispatches.Add(1)
						c, b, e := w.(http.Hijacker).Hijack()
						if e != nil {
							return
						}
						defer c.Close()
						if afterHeaders {
							fmt.Fprint(b, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx")
							b.Flush()
						}
					}))
					defer up.Close()
					f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), pool, nil)
					boundedRequest(t, f, "/warm")
					// NewRequest supplies GetBody, and the idempotency header must not create
					// permission to replay at either the single or selected-member boundary.
					r, _ := http.NewRequest(method, "http://"+f.address()+"/disconnect", strings.NewReader("synthetic-body"))
					r.Header.Set("Idempotency-Key", "synthetic-no-replay")
					res, _ := boundedClient(t).Do(r)
					if res != nil {
						io.Copy(io.Discard, res.Body)
						res.Body.Close()
					}
					if n := dispatches.Load(); n != 1 {
						t.Fatalf("dispatches=%d, want exactly 1", n)
					}
					wantCode := "upstream_unavailable"
					if afterHeaders {
						wantCode = "http_transfer_unavailable"
					}
					d := boundedWaitDiagnostic(t, f, wantCode)
					wantResponses := uint64(1)
					if afterHeaders {
						wantResponses++
					}
					if d.Failures != 1 || d.Responses != wantResponses {
						t.Fatal(d)
					}
					if pool {
						for _, m := range f.backendPool.members {
							m.view.Store(&BackendHealthView{Code: "unhealthy"})
						}
						boundedRequest(t, f, "/all-failed")
						if d := boundedWaitDiagnostic(t, f, "backend_pool_unavailable"); d.Status != 503 {
							t.Fatalf("pool rejection status = %d, want 503", d.Status)
						}
						if dispatches.Load() != 1 {
							t.Fatal("all-failed selection dispatched or retried")
						}
					}
				})
			}
		}
	}
}

func TestHTTPTransferEarlyUploadResponse(t *testing.T) {
	for _, framing := range []string{"length", "chunked", "expect100"} {
		for _, status := range []int{401, 413} {
			t.Run(fmt.Sprintf("%s %d", framing, status), func(t *testing.T) {
				ln, e := net.Listen("tcp4", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				defer ln.Close()
				var dispatches atomic.Int32
				peerDone := make(chan struct{})
				go func() {
					defer close(peerDone)
					c, e := ln.Accept()
					if e != nil {
						return
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(3 * time.Second))
					r, e := http.ReadRequest(bufio.NewReader(c))
					if e != nil {
						return
					}
					_ = r
					dispatches.Add(1)
					fmt.Fprintf(c, "HTTP/1.1 %d Rejected\r\nContent-Length: 0\r\n\r\n", status)
					io.Copy(io.Discard, c)
				}()
				f := boundedProxyFixture(t, ln.Addr().String(), false, func(s *Spec) { s.HTTPTransfer.UploadSeconds = 5 })
				c, e := net.DialTimeout("tcp", f.address(), time.Second)
				if e != nil {
					t.Fatal(e)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
				header := "Content-Length: 1000000\r\n"
				body := "x"
				if framing == "chunked" {
					header = "Transfer-Encoding: chunked\r\n"
					body = "1\r\nx\r\n"
				}
				if framing == "expect100" {
					header += "Expect: 100-continue\r\n"
				}
				start := time.Now()
				fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\n%s\r\n%s", f.address(), header, body)
				_, e = io.Copy(io.Discard, c)
				if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
					t.Error("early final response left downstream draining incomplete upload")
				}
				if time.Since(start) > time.Second {
					t.Error("early final response waited instead of aborting")
				}
				c.Close()
				d := boundedWaitDiagnostic(t, f, "http_transfer_incomplete_upload")
				if d.Responses != 1 || d.Failures != 1 || d.Status != status {
					t.Fatal(d)
				}
				if dispatches.Load() != 1 {
					t.Fatal("early response replayed")
				}
				select {
				case <-peerDone:
				case <-time.After(time.Second):
					t.Fatal("upstream connection leaked")
				}
			})
		}
	}
}

func TestHTTPTransferDispatchBoundary(t *testing.T) {
	var f *forward
	admitted := make(chan int, 4)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		n := len(f.httpTransfers)
		f.mu.Unlock()
		admitted <- n
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	f = boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, func(s *Spec) {
		s.HTTPHost = "business.test:18080"
		s.HTTPCORS = &HTTPCORSPolicy{Origins: []string{"https://app.test"}, Methods: []string{"GET"}}
	})
	for _, tc := range []struct {
		path, host, method string
		headers            http.Header
		want               int
	}{
		{"/", "wrong.test", "GET", nil, 421}, {"/.happy-auth/login", "business.test:18080", "GET", nil, 404},
		{"/", "business.test:18080", "OPTIONS", http.Header{"Origin": {"https://app.test"}, "Access-Control-Request-Method": {"GET"}}, 204},
		{"/", "business.test:18080", "GET", http.Header{"Connection": {"upgrade"}, "Upgrade": {"websocket"}}, 501},
		{"/", "business.test:18080", "GET", nil, 200},
	} {
		req, _ := http.NewRequest(tc.method, "http://"+f.address()+tc.path, nil)
		req.Host = tc.host
		req.Header = tc.headers
		res, e := boundedClient(t).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Fatal(tc, res.StatusCode)
		}
	}
	select {
	case n := <-admitted:
		if n != 1 {
			t.Fatalf("ordinary dispatch has %d leases, want 1", n)
		}
	default:
		t.Fatal("ordinary request did not dispatch")
	}
	select {
	case n := <-admitted:
		t.Fatal("local gate reached upstream", n)
	default:
	}
	// An auth denial must happen before even a missing connection owner is
	// consulted. No authenticated runtime or credentials are needed for denial.
	auth := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, func(s *Spec) { s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"} })
	if status, _, e := boundedRequest(t, auth, "/"); e != nil || status != 503 {
		t.Fatal(status, e)
	}
	if d := auth.httpDiagnostics(); d.Failures != 0 {
		t.Fatal("auth denial entered transfer", d)
	}
}

func TestHTTPTransferCompletionDiagnostics(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		t.Run(fmt.Sprintf("direct close bounded=%v", bounded), func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
			defer up.Close()
			f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, func(s *Spec) {
				if !bounded {
					s.HTTPTransfer = nil
				}
			})
			if status, body, e := boundedRequest(t, f, "/"); e != nil || status != 200 || body != "ok" {
				t.Fatal(status, body, e)
			}
			want := "upstream_response"
			if bounded {
				want = "http_transfer_completion_unverified"
			}
			d := boundedWaitDiagnostic(t, f, want)
			if d.Requests != 1 || d.Responses != 1 || d.Failures != 0 || d.Rejected != 0 || d.Status != 200 {
				t.Fatal(d)
			}
		})
	}
	t.Run("late failure counts once without replacing newer request", func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/old" {
				c, b, e := w.(http.Hijacker).Hijack()
				if e != nil {
					return
				}
				defer c.Close()
				fmt.Fprint(b, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx")
				b.Flush()
				close(started)
				<-release
				return
			}
			w.WriteHeader(201)
			io.WriteString(w, "new")
		}))
		defer up.Close()
		f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, nil)
		oldDone := make(chan struct{})
		go func() {
			defer close(oldDone)
			res, e := boundedClient(t).Get("http://" + f.address() + "/old")
			if e == nil {
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
		}()
		<-started
		boundedWaitDiagnostic(t, f, "upstream_response")
		if status, _, e := boundedRequest(t, f, "/new"); e != nil || status != 201 {
			t.Fatal(status, e)
		}
		d := boundedWaitDiagnostic(t, f, "http_transfer_completion_unverified")
		if d.Status != 201 {
			t.Fatal(d)
		}
		close(release)
		<-oldDone
		end := time.Now().Add(time.Second)
		for time.Now().Before(end) && f.httpDiagnostics().Failures != 1 {
			time.Sleep(time.Millisecond)
		}
		d = f.httpDiagnostics()
		if d.Code != "http_transfer_completion_unverified" || d.Status != 201 || d.Responses != 2 || d.Failures != 1 {
			t.Fatal(d)
		}
	})
}

// The preexisting pool DNS guard belongs before long-socket admission, just as
// the single DNS guard does. A rejected resolution must not acquire a lease.
func TestHTTPTransferDispatchPoolDNSAdmission(t *testing.T) {
	dns := newBackendDNSPeer(t)
	dns.change([]string{"127.0.0.2"}, 60, "")
	policy := transferPolicy()
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer secondary.Close()
	s := Spec{Kind: "http", Name: "dns-admission", Listen: freeAddress(t), Target: "upstream.test:19090", HTTPTransfer: &policy,
		BackendDNS:  &BackendDNSPolicy{Resolver: dns.conn.LocalAddr().String(), Addresses: []string{"127.0.0.1"}},
		BackendPool: &BackendPoolPolicy{Mode: "priority", HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 100, Targets: []BackendTarget{{Target: strings.TrimPrefix(secondary.URL, "http://")}}}}
	f, e := newForward(s, make(chan struct{}, 64))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	leased := make(chan bool, 1)
	handler := f.server.Handler
	f.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			c := r.Context().Value(httpTransferConnectionKey{}).(*httpTransferConnection)
			c.mu.Lock()
			active := c.current != nil
			c.mu.Unlock()
			leased <- active
		}()
		handler.ServeHTTP(w, r)
	})
	go f.server.Serve(f.l)
	boundedRequest(t, f, "/")
	select {
	case active := <-leased:
		if active {
			t.Fatal("pool DNS rejection acquired a long transfer lease")
		}
	case <-time.After(time.Second):
		t.Fatal("DNS rejection did not finish")
	}
}

func TestHTTPTransferTransportTLSAndDNSPins(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, name := range []string{"upstream.test", "wrong.test"} {
			t.Run(fmt.Sprintf("pool=%v name=%s", pool, name), func(t *testing.T) {
				dns := newBackendDNSPeer(t)
				dns.change([]string{"127.0.0.1"}, 60, "")
				public, key := frontendNamedMaterial(t, name)
				pair, e := tls.X509KeyPair(public, key)
				if e != nil {
					t.Fatal(e)
				}
				var requests atomic.Int32
				up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.ProtoMajor != 1 {
						t.Error("ordinary profile negotiated HTTP/2")
					}
					if r.Method != "HEAD" {
						requests.Add(1)
					}
					fmt.Fprint(w, r.TLS.ServerName)
				}))
				up.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
				up.Config.ErrorLog = log.New(io.Discard, "", 0)
				up.EnableHTTP2 = true
				up.StartTLS()
				defer up.Close()
				_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
				f := boundedProxyFixture(t, "upstream.test:"+port, pool, func(s *Spec) {
					s.BackendDNS = &BackendDNSPolicy{Resolver: dns.conn.LocalAddr().String(), Addresses: []string{"127.0.0.1"}}
					s.UpstreamScheme = "https"
					s.TLSRootPEM = string(public)
				})
				if pool && name == "wrong.test" {
					// Isolate ordinary TLS verification from the independently failing probe.
					f.backendPool.members[0].view.Store(&BackendHealthView{Code: "healthy", ExpiresAt: time.Now().Add(time.Hour)})
				}
				status, body, _ := boundedRequest(t, f, "/")
				if name == "upstream.test" {
					if status != 200 || body != "upstream.test" || requests.Load() != 1 {
						t.Fatal(status, body, requests.Load())
					}
				} else {
					if status == 200 || requests.Load() != 0 {
						t.Fatal("TLS identity check bypassed", status, requests.Load())
					}
					boundedWaitDiagnostic(t, f, "upstream_tls_failed")
				}
				var tr *http.Transport
				if pool {
					tr = f.backendPool.members[0].transfer
				} else {
					tr = f.transferTransport
				}
				if tr == nil {
					t.Fatal("ordinary TLS transport absent")
				}
				// Calling the real retained authority with an unapproved address must fail
				// before I/O, rather than creating another DNS resolver or authority path.
				c, e := tr.DialContext(context.Background(), "tcp", "other.test:"+port)
				if c != nil {
					c.Close()
				}
				if e == nil {
					t.Fatal("dial escaped original literal pins")
				}
				if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != "upstream.test" {
					t.Fatal("TLS verification policy changed")
				}
			})
		}
	}
}

func TestHTTPTransferTransportOwnerBounds(t *testing.T) {
	p := transferPolicy()
	s := Spec{Kind: "http", Target: "127.0.0.1:1", HTTPTransfer: &p}
	for _, max := range []int{16, 64} {
		tr, e := newHTTPTransferTransport(s, (&net.Dialer{}).DialContext, max)
		if e != nil {
			t.Fatal(e)
		}
		if tr.Proxy != nil || !tr.DisableKeepAlives || tr.MaxConnsPerHost != max || tr.TLSHandshakeTimeout != 5*time.Second || tr.ResponseHeaderTimeout != time.Second || tr.MaxResponseHeaderBytes != 32<<10 || tr.Protocols == nil || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() || tr.Protocols.UnencryptedHTTP2() {
			t.Fatal("ordinary bounded transport contract changed")
		}
		tr.CloseIdleConnections()
	}
	started := time.Now()
	tr, e := newHTTPTransferTransport(s, func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }, 64)
	if e != nil {
		t.Fatal(e)
	}
	_, e = tr.DialContext(context.Background(), "tcp", s.Target)
	if e == nil || time.Since(started) < 900*time.Millisecond || time.Since(started) > 2*time.Second {
		t.Fatal("dial was not bounded at one second", e, time.Since(started))
	}
	invalid := copySpec(s)
	invalid.HTTPTransfer.ResponseHeaderSeconds = 0
	if _, e = newHTTPTransferTransport(invalid, (&net.Dialer{}).DialContext, 64); e == nil {
		t.Fatal("invalid policy created a transport")
	}
}

func TestHTTPTransferNoReplayGetBodyDispatch(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(fmt.Sprintf("pool=%v", pool), func(t *testing.T) {
			var dispatched atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "HEAD" {
					return
				}
				io.Copy(io.Discard, r.Body)
				dispatched.Add(1)
				io.WriteString(w, "ok")
			}))
			defer up.Close()
			f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), pool, nil)
			h := newTransferHarness(t)
			_, lease := h.begin(t, http.NoBody)
			req, _ := http.NewRequestWithContext(context.WithValue(context.Background(), httpTransferLeaseKey{}, lease), "POST", up.URL, strings.NewReader("one-body"))
			var rewinds atomic.Int32
			req.GetBody = func() (io.ReadCloser, error) {
				rewinds.Add(1)
				return io.NopCloser(strings.NewReader("second-body")), nil
			}
			req.Header.Set("Idempotency-Key", "synthetic")
			var rt http.RoundTripper = httpTransferRoundTripper{business: f.transport, transfer: f.transferTransport}
			if pool {
				rt = f.backendPool
			}
			res, e := rt.RoundTrip(req)
			if e != nil {
				t.Fatal(e)
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if rewinds.Load() != 0 || dispatched.Load() != 1 {
				t.Fatal("request body replayed", rewinds.Load(), dispatched.Load())
			}
			lease.FinishHandler(true)
			h.server.ConnState(h.conn, http.StateIdle)
		})
	}
}

func TestHTTPTransferCompletionDiagnosticsRaces(t *testing.T) {
	for _, reason := range []string{"http_transfer_total_timeout", "http_transfer_upload_timeout", "http_transfer_aborted", "http_transfer_request_canceled"} {
		t.Run(reason, func(t *testing.T) {
			h := newTransferHarness(t)
			r, l := h.begin(t, http.NoBody)
			r = h.owner.observeHTTPTransfer(r, l)
			d := httpTransferDiagnosticFromContext(r.Context())
			d.response("upstream_response", 200)
			var wg sync.WaitGroup
			// Competing terminal sources all race through the real lease. Completion
			// drains them and produces one event, not one counter per callback.
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); l.Abort(reason) }()
			}
			wg.Wait()
			l.FinishHandler(true)
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); h.server.ConnState(h.conn, http.StateClosed) }()
			}
			wg.Wait()
			want := reason
			if reason == "http_transfer_aborted" || reason == "http_transfer_request_canceled" {
				want = "http_transfer_unavailable"
			}
			got := boundedWaitDiagnostic(t, h.owner, want)
			if got.Responses != 1 || got.Failures != 1 || got.Status != 200 {
				t.Fatal(got)
			}
			// Neither a duplicate late Closed event nor a neutral publication can
			// degrade the known failure or increment a response a second time.
			d.complete("http_transfer_completion_unverified")
			d.complete(reason)
			if after := h.owner.httpDiagnostics(); after != got {
				t.Fatal("duplicate completion changed counters/snapshot", after, got)
			}
		})
	}
	t.Run("idle then closed stays response", func(t *testing.T) {
		h := newTransferHarness(t)
		r, l := h.begin(t, http.NoBody)
		r = h.owner.observeHTTPTransfer(r, l)
		httpTransferDiagnosticFromContext(r.Context()).response("upstream_response", 200)
		l.FinishHandler(true)
		h.server.ConnState(h.conn, http.StateIdle)
		h.server.ConnState(h.conn, http.StateClosed)
		if d := h.owner.httpDiagnostics(); d.Code != "upstream_response" || d.Responses != 1 || d.Failures != 0 {
			t.Fatal(d)
		}
	})
}

// Avoid allocating a whole body: only the caller's small fixed buffer exists.
type boundedZeroReader struct{}

func (boundedZeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestHTTPTransferDispatchBlockedCancellation(t *testing.T) {
	for _, phase := range []string{"body-read", "upstream-write", "downstream-write"} {
		t.Run(phase, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			var up *httptest.Server
			if phase == "upstream-write" {
				up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/sibling" {
						io.WriteString(w, "ok")
						return
					}
					close(entered)
					<-release
				}))
			} else if phase == "downstream-write" {
				up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/sibling" {
						io.WriteString(w, "ok")
						return
					}
					close(entered)
					io.CopyBuffer(w, io.LimitReader(boundedZeroReader{}, 32<<20), make([]byte, 32<<10))
				}))
			} else {
				up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/sibling" {
						io.WriteString(w, "ok")
						return
					}
					close(entered)
					io.Copy(io.Discard, r.Body)
				}))
			}
			defer func() { close(release); up.Close() }()
			meter := &boundedWriteMeter{}
			f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, func(s *Spec) { s.HTTPTransfer.UploadSeconds = 5 }, func(f *forward) {
				if phase == "downstream-write" {
					f.l = boundedMeterListener{Listener: f.l, meter: meter}
				}
				if phase == "upstream-write" {
					dial := f.transferTransport.DialContext
					f.transferTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
						c, e := dial(ctx, network, address)
						if e != nil {
							return nil, e
						}
						if tcp, ok := c.(*net.TCPConn); ok {
							tcp.SetWriteBuffer(1024)
						}
						return &boundedMeterConn{Conn: c, meter: meter}, nil
					}
				}
			})
			c, e := net.DialTCP("tcp", nil, f.l.Addr().(*net.TCPAddr))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if phase == "downstream-write" {
				c.SetReadBuffer(1024)
				fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", f.address())
			} else {
				c.SetWriteBuffer(1024)
				fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 33554432\r\n\r\nx", f.address())
				if phase == "upstream-write" {
					go io.CopyBuffer(c, io.LimitReader(boundedZeroReader{}, 32<<20-1), make([]byte, 32<<10))
				}
			}
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("upstream did not enter blocked phase")
			}
			var lease *httpTransferLease
			end := time.Now().Add(time.Second)
			for time.Now().Before(end) {
				f.mu.Lock()
				for l := range f.httpTransfers {
					lease = l
				}
				f.mu.Unlock()
				if lease != nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if lease == nil {
				t.Fatal("blocked ordinary exchange has no lease")
			}
			if phase != "body-read" {
				boundedWaitBackpressure(t, meter)
			} else if lease.UploadComplete() {
				t.Fatal("body-read fixture unexpectedly reached EOF")
			}
			// Cancel the actual transport context and actual downstream connection,
			// without adding Task 4's forward/auth lifetime plumbing in this task.
			lease.Abort("http_transfer_total_timeout")
			if d := boundedWaitDiagnostic(t, f, "http_transfer_total_timeout"); d.Failures != 1 {
				t.Fatal(d)
			}
			select {
			case <-lease.endDone:
			case <-time.After(time.Second):
				t.Fatal("blocked transfer retained resources")
			}
			c.Close()
			// A different connection and ordinary rule remain usable.
			sibling := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, func(s *Spec) { s.HTTPTransfer = nil })
			if status, body, e := boundedRequest(t, sibling, "/sibling"); e != nil || status != 200 || body != "ok" {
				t.Fatal("sibling was interrupted", status, body, e)
			}
			if sibling.httpDiagnostics().Failures != 0 {
				t.Fatal("sibling diagnostic contaminated")
			}
		})
	}
}

func TestHTTPTransferTransportPoolHealthKeepsOrdinaryStream(t *testing.T) {
	var unhealthy atomic.Bool
	var dispatches atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			if unhealthy.Load() {
				w.WriteHeader(503)
			}
			return
		}
		dispatches.Add(1)
		w.Header().Set("Content-Length", "2")
		io.WriteString(w, "x")
		w.(http.Flusher).Flush()
		close(started)
		<-release
		io.WriteString(w, "y")
	}))
	defer up.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), true, nil)
	finished := make(chan string, 1)
	client := boundedClient(t)
	go func() {
		res, e := client.Get("http://" + f.address() + "/")
		if e != nil {
			finished <- e.Error()
			return
		}
		b, e := io.ReadAll(res.Body)
		res.Body.Close()
		if e != nil {
			finished <- e.Error()
		} else {
			finished <- string(b)
		}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("stream did not start")
	}
	unhealthy.Store(true)
	f.backendPool.probeMember(f.backendPool.members[0])
	if f.backendPool.members[0].view.Load().Code != "unhealthy" {
		t.Fatal("probe did not observe ordinary health failure")
	}
	select {
	case result := <-finished:
		t.Fatal("health failure terminated an existing ordinary stream", result)
	default:
	}
	close(release)
	select {
	case result := <-finished:
		if result != "xy" {
			t.Fatal(result)
		}
	case <-time.After(time.Second):
		t.Fatal("ordinary stream did not finish")
	}
	if dispatches.Load() != 1 {
		t.Fatal("health failure migrated/replayed an existing stream")
	}
}

func TestHTTPTransferTransportWebsocketBranches(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, secure := range []bool{false, true} {
			t.Run(fmt.Sprintf("pool=%v secure=%v", pool, secure), func(t *testing.T) {
				echo := websocketFixture(t)
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == "HEAD" {
						return
					}
					time.Sleep(1200 * time.Millisecond)
					echo.Config.Handler.ServeHTTP(w, r)
				})
				var up *httptest.Server
				if secure {
					up = httptest.NewTLSServer(handler)
				} else {
					up = httptest.NewServer(handler)
				}
				defer up.Close()
				target := up.Listener.Addr().String()
				f := boundedProxyFixture(t, target, pool, func(s *Spec) {
					s.WebSocket = true
					if secure {
						s.UpstreamScheme = "https"
						s.TLSRootPEM = rootPEM(up)
					}
				})
				s := f.spec
				s.Listen = f.address()
				c, b, res := dialWebSocket(t, s, "http://"+s.Listen, wsKey)
				defer c.Close()
				if res.StatusCode != 101 {
					t.Fatal("websocket inherited ordinary header budget", res.Status)
				}
				wildcardEcho(t, c, b)
				f.mu.Lock()
				n := len(f.httpTransfers)
				f.mu.Unlock()
				if n != 0 {
					t.Fatal("websocket acquired ordinary lease")
				}
			})
		}
	}
}

// Empty-body GET is replayable even without GetBody. Only a fresh upstream
// connection rules out net/http's reused-socket retry after a pre-header EOF.
func TestHTTPTransferNoReplayEmptyGET(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(fmt.Sprintf("pool=%v", pool), func(t *testing.T) {
			var dispatches atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "HEAD" {
					return
				}
				if r.URL.Path == "/warm" {
					io.WriteString(w, "ok")
					return
				}
				dispatches.Add(1)
				c, _, e := w.(http.Hijacker).Hijack()
				if e == nil {
					c.Close()
				}
			}))
			defer up.Close()
			f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), pool, nil)
			if status, _, e := boundedRequest(t, f, "/warm"); e != nil || status != 200 {
				t.Fatal(status, e)
			}
			boundedRequest(t, f, "/disconnect")
			if n := dispatches.Load(); n != 1 {
				t.Fatalf("empty GET dispatched %d times, want 1", n)
			}
			if d := boundedWaitDiagnostic(t, f, "upstream_unavailable"); d.Failures != 1 {
				t.Fatal(d)
			}
		})
	}
}

func TestHTTPTransferCompletionDiagnosticsWireBudgets(t *testing.T) {
	for _, phase := range []string{"upload", "total"} {
		t.Run(phase, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if phase == "upload" {
					io.Copy(io.Discard, r.Body)
					return
				}
				w.Header().Set("Content-Length", "100")
				io.WriteString(w, "x")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer up.Close()
			f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, nil)
			c, e := net.DialTimeout("tcp", f.address(), time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(7 * time.Second))
			start := time.Now()
			if phase == "upload" {
				fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 1000000\r\n\r\nx", f.address())
			} else {
				fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", f.address())
			}
			_, e = io.Copy(io.Discard, c)
			if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
				t.Fatal("wire budget did not close connection")
			}
			code := "http_transfer_upload_timeout"
			responses := uint64(0)
			minimum := 900 * time.Millisecond
			if phase == "total" {
				code = "http_transfer_total_timeout"
				responses = 1
				minimum = 4900 * time.Millisecond
			}
			if elapsed := time.Since(start); elapsed < minimum {
				t.Fatal("deadline fired prematurely", elapsed)
			}
			d := boundedWaitDiagnostic(t, f, code)
			if d.Failures != 1 || d.Responses != responses || d.Rejected != 0 {
				t.Fatal(d)
			}
		})
	}
}

// Test-only I/O meters prove the cancellation sites are actually backpressured.
// They are never used as product completion evidence or in TLS production paths.
type boundedWriteMeter struct {
	bytes   atomic.Int64
	pending atomic.Int32
}
type boundedMeterConn struct {
	net.Conn
	meter *boundedWriteMeter
}

func (c *boundedMeterConn) Write(p []byte) (int, error) {
	c.meter.pending.Add(1)
	defer c.meter.pending.Add(-1)
	n, e := c.Conn.Write(p)
	c.meter.bytes.Add(int64(n))
	return n, e
}

type boundedMeterListener struct {
	net.Listener
	meter *boundedWriteMeter
}

func (l boundedMeterListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &boundedMeterConn{Conn: c, meter: l.meter}, nil
}
func boundedWaitBackpressure(t *testing.T, m *boundedWriteMeter) {
	t.Helper()
	end := time.Now().Add(2 * time.Second)
	previous := int64(-1)
	stable := time.Now()
	for time.Now().Before(end) {
		n := m.bytes.Load()
		if n != previous || m.pending.Load() == 0 {
			previous = n
			stable = time.Now()
		}
		if n > 0 && m.pending.Load() > 0 && time.Since(stable) > 100*time.Millisecond {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("synthetic socket did not backpressure: written=%d pending=%d", m.bytes.Load(), m.pending.Load())
}

func TestHTTPTransferTransportCleanup(t *testing.T) {
	for _, mode := range []string{"single-close", "pool-close", "pool-revoke"} {
		t.Run(mode, func(t *testing.T) {
			var opened, closed atomic.Int32
			peer := func() *httptest.Server {
				s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
				s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
					if state == http.StateNew {
						opened.Add(1)
					}
					if state == http.StateClosed {
						closed.Add(1)
					}
				}
				s.Start()
				t.Cleanup(s.Close)
				return s
			}
			a, b := peer(), peer()
			p := transferPolicy()
			s := Spec{Kind: "http", Name: "cleanup", Listen: freeAddress(t), Target: a.Listener.Addr().String(), HTTPTransfer: &p}
			if mode != "single-close" {
				s.BackendPool = &BackendPoolPolicy{Mode: "priority", HealthPath: "/health", IntervalSeconds: 2, TimeoutMillis: 100, Targets: []BackendTarget{{Target: b.Listener.Addr().String()}}}
			}
			f, e := newForward(s, make(chan struct{}, 64))
			if e != nil {
				t.Fatal(e)
			}
			defer f.close()
			type entry struct {
				tr     *http.Transport
				target string
			}
			entries := []entry{{f.transport, s.Target}}
			if f.transferTransport != nil {
				entries = append(entries, entry{f.transferTransport, s.Target})
			}
			if f.backendPool != nil {
				for _, m := range f.backendPool.members {
					entries = append(entries, entry{m.transport, m.spec.Target}, entry{m.probe, m.spec.Target}, entry{m.transfer, m.spec.Target})
				}
			}
			for _, entry := range entries {
				// Isolate the close owner's effect. In production these transports do not
				// retain idle sockets; enabling reuse BEFORE first use creates owned idle
				// sockets here so missing cleanup of any one transport is observable.
				entry.tr.DisableKeepAlives = false
				req, _ := http.NewRequest("GET", "http://"+entry.target+"/", nil)
				res, e := entry.tr.RoundTrip(req)
				if e != nil {
					t.Fatal(e)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
			if opened.Load() != int32(len(entries)) {
				t.Fatal("cleanup fixture did not create one socket per owner", opened.Load(), len(entries))
			}
			if mode == "pool-revoke" {
				f.backendPool.revoke(&BackendDNSDiagnostic{Code: "backend_dns_changed"})
			} else {
				f.close()
			}
			// The unused f.transport in a pool is still a forward-owned transport and
			// closes with forward.close, whereas pool.revoke owns only member sockets.
			want := opened.Load()
			if mode == "pool-revoke" {
				want--
			}
			end := time.Now().Add(time.Second)
			for time.Now().Before(end) && closed.Load() < want {
				time.Sleep(time.Millisecond)
			}
			if closed.Load() != want {
				t.Fatalf("%s closed %d/%d owned idle sockets", mode, closed.Load(), want)
			}
		})
	}
}

func TestHTTPTransferCompletionDiagnosticsNeutralAttribution(t *testing.T) {
	old := newTransferHarness(t)
	r, l := old.begin(t, http.NoBody)
	r = old.owner.observeHTTPTransfer(r, l)
	httpTransferDiagnosticFromContext(r.Context()).response("upstream_response", 200)
	newer := newTransferHarness(t)
	newer.owner = old.owner
	r2, l2 := newer.begin(t, http.NoBody)
	r2 = newer.owner.observeHTTPTransfer(r2, l2)
	httpTransferDiagnosticFromContext(r2.Context()).response("upstream_response", 201)
	l.FinishHandler(true)
	old.server.ConnState(old.conn, http.StateClosed)
	// Wait for the old consumer, not only its producer's endDone barrier.
	d := httpTransferDiagnosticFromContext(r.Context())
	end := time.Now().Add(time.Second)
	for time.Now().Before(end) {
		old.owner.mu.Lock()
		done := d.terminal
		old.owner.mu.Unlock()
		if done {
			break
		}
		time.Sleep(time.Millisecond)
	}
	got := old.owner.httpDiagnostics()
	if got.Code != "upstream_response" || got.Status != 201 || got.Responses != 2 || got.Failures != 0 || got.Rejected != 0 {
		t.Fatal("old neutral completion displaced newer connection", got)
	}
	// A newer legacy/local observation also invalidates the transfer snapshot.
	newer.owner.httpObservation("cors_preflight", 204, false, false)
	l2.FinishHandler(true)
	newer.server.ConnState(newer.conn, http.StateClosed)
	d2 := httpTransferDiagnosticFromContext(r2.Context())
	end = time.Now().Add(time.Second)
	for time.Now().Before(end) {
		old.owner.mu.Lock()
		done := d2.terminal
		old.owner.mu.Unlock()
		if done {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := old.owner.httpDiagnostics(); got.Code != "cors_preflight" || got.Status != 204 || got.Responses != 3 || got.Failures != 0 {
		t.Fatal("late completion displaced local observation", got)
	}
}

type boundedPanicWriter struct {
	*httptest.ResponseRecorder
	value any
}

func (w boundedPanicWriter) Write([]byte) (int, error) { panic(w.value) }

func TestHTTPTransferDispatchPreservesPanic(t *testing.T) {
	for _, value := range []any{"owned downstream panic", http.ErrAbortHandler} {
		t.Run(fmt.Sprint(value), func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "body") }))
			defer up.Close()
			p := transferPolicy()
			f, e := newForward(Spec{Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), HTTPTransfer: &p}, make(chan struct{}, 64))
			if e != nil {
				t.Fatal(e)
			}
			defer f.close()
			h := newTransferHarness(t)
			r := httptest.NewRequest("GET", "/", nil).WithContext(h.ctx)
			r.Host = f.address()
			var caught any
			func() {
				defer func() { caught = recover() }()
				f.server.Handler.ServeHTTP(boundedPanicWriter{ResponseRecorder: httptest.NewRecorder(), value: value}, r)
			}()
			if caught != value {
				t.Fatalf("proxy changed/swallowed panic: got %v, want %v", caught, value)
			}
			h.server.ConnState(h.conn, http.StateClosed)
			if d := boundedWaitDiagnostic(t, f, "http_transfer_unavailable"); d.Failures != 1 || d.Responses != 1 {
				t.Fatal(d)
			}
			f.mu.Lock()
			n := len(f.httpTransfers)
			f.mu.Unlock()
			if n != 0 {
				t.Fatal("panic retained active lease")
			}
		})
	}
}

// Occupy any concrete port that a fixture has chosen but not yet bound.
// Holding the original ephemeral listener eliminates that handoff.
func TestBoundedProxyFixtureBindsEphemeralPortAtUse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "owned fixture")
	}))
	t.Cleanup(upstream.Close)
	f := boundedProxyFixture(t, strings.TrimPrefix(upstream.URL, "http://"), true, func(s *Spec) {
		held, err := net.Listen("tcp4", s.Listen)
		if err == nil {
			// The old fixture exposed its chosen address without a socket.
			t.Cleanup(func() { _ = held.Close() })
		} else if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	})
	if status, body, err := boundedRequest(t, f, "/"); err != nil || status != http.StatusOK || body != "owned fixture" {
		t.Fatal(status, body, err)
	}
}

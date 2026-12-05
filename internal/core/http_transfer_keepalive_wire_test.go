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

type transferKeepFixture struct {
	gateway                   *Gateway
	principal                 Principal
	old, next, short, site    Spec
	secure                    *tls.Config
	firstRelease, pipeRelease chan struct{}
	pipeEntered, pipeNext     chan struct{}
	firstOnce, pipeOnce       sync.Once
	upstreamRequests          atomic.Int32
}

func newTransferKeepFixture(t *testing.T, useTLS bool) *transferKeepFixture {
	t.Helper()
	fixture := &transferKeepFixture{firstRelease: make(chan struct{}), pipeRelease: make(chan struct{}), pipeEntered: make(chan struct{}), pipeNext: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.upstreamRequests.Add(1)
		var payload [2048]byte
		for i := range payload {
			payload[i] = byte(i)
		}
		w.Header().Set("Content-Length", "2048")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write(payload[:1024])
		w.(http.Flusher).Flush()
		switch r.URL.Path {
		case "/first":
			select {
			case <-fixture.firstRelease:
			case <-ctx.Done():
			case <-r.Context().Done():
			}
		case "/hold":
			timer := time.NewTimer(transferWireSpan)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
			case <-r.Context().Done():
			}
		case "/pipeline":
			close(fixture.pipeEntered)
			select {
			case <-fixture.pipeRelease:
			case <-ctx.Done():
			case <-r.Context().Done():
			}
		case "/pipeline-next":
			close(fixture.pipeNext)
		}
		_, _ = w.Write(payload[1024:])
	}))
	t.Cleanup(up.Close)
	fixture.gateway, fixture.principal, _ = accessGateway(t)
	t.Cleanup(cancel)
	listen := freeAddress(t)
	target := strings.TrimPrefix(up.URL, "http://")
	fixture.old = sharedSpec(t, "keep-old", listen, "business.test", target, "/old")
	p := transferPolicy()
	fixture.old.HTTPTransfer = &p
	fixture.next = sharedSpec(t, "keep-next", listen, "business.test", target, "/new")
	p2 := *transferPolicyFixture()
	fixture.next.HTTPTransfer = &p2
	fixture.short = sharedSpec(t, "keep-short", listen, "business.test", target, "/short")
	fixture.site = staticSpec(t, fixture.gateway, "keep-wire-site")
	fixture.site.Listen, fixture.site.HTTPHost = listen, fixture.old.HTTPHost
	fixture.site.HTTPPathPrefix, fixture.site.HTTPStripPrefix = "/site", true
	fixture.site.StaticPolicy = &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "no-store"}
	for _, s := range []Spec{fixture.old, fixture.next, fixture.short, fixture.site} {
		applyShared(t, fixture.gateway, fixture.principal, s, "keep-"+s.Name)
	}
	if useTLS {
		cert, key := frontendSyntheticMaterial(t)
		plan, err := fixture.gateway.PreviewPublicCertificate(fixture.principal, "server-cert", string(cert), true)
		if err != nil {
			t.Fatal(err)
		}
		job, err := fixture.gateway.Execute(fixture.principal, plan.ID, "keep-public-cert")
		if err != nil || job.Status != "succeeded" {
			t.Fatal("owned keepalive certificate", err, job.Status)
		}
		frontendApprove(t, fixture.gateway, fixture.principal, fixture.old, key)
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(cert) {
			t.Fatal("owned keepalive root")
		}
		fixture.secure = &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	}
	return fixture
}

func (f *transferKeepFixture) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", f.old.Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.SetDeadline(time.Now().Add(50 * time.Second)); err != nil {
		c.Close()
		t.Fatal(err)
	}
	if f.secure != nil {
		secure := tls.Client(c, f.secure.Clone())
		if err = secure.Handshake(); err != nil {
			c.Close()
			t.Fatal(err)
		}
		return secure
	}
	return c
}

func (f *transferKeepFixture) send(t *testing.T, c net.Conn, reader *bufio.Reader, method, path, headers string) *http.Response {
	t.Helper()
	if _, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", method, path, f.old.HTTPHost, headers); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(reader, &http.Request{Method: method})
	if err != nil {
		t.Fatal("same connection response", err)
	}
	return response
}

func transferKeepVector(t *testing.T, response *http.Response, status int) {
	t.Helper()
	d := transferWireRead(response.Body, 2048)
	response.Body.Close()
	if response.StatusCode != status || d.Err != nil || d.Bytes != 2048 || d.SHA256 != transferWireExpected(2048) {
		t.Fatalf("same connection vector incomplete: status=%d bytes=%d error=%T", response.StatusCode, d.Bytes, d.Err)
	}
}

func transferKeepOwner(t *testing.T, g *Gateway, name string) *forward {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	f := g.forwards[name]
	if f == nil {
		t.Fatal("missing owned forward")
	}
	return f
}

// Read the already reviewed producer's registration/ending barrier, never its
// single Completion event: Task3 remains that event's only receiver.
func transferKeepActiveLease(t *testing.T, f *forward) *httpTransferLease {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.httpTransfers) != 1 {
		t.Fatalf("controlled in-flight request leases=%d, want 1", len(f.httpTransfers))
	}
	for lease := range f.httpTransfers {
		return lease
	}
	return nil
}

func transferKeepEnded(t *testing.T, lease *httpTransferLease) {
	t.Helper()
	select {
	case <-lease.endDone:
	case <-time.After(time.Second):
		t.Fatal("real request did not cross the producer ending barrier")
	}
}

// The newer response really outlives 35 seconds on one TCP/TLS connection.
// The main client never redials: every transition and both pre-sent pipeline
// requests use one raw TCP/TLS connection. The second profile spans the first
// profile's actual five-second absolute deadline, while stale callbacks run.
func TestHTTPTransferWireKeepAlive(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls-%t", useTLS), func(t *testing.T) {
			f := newTransferKeepFixture(t, useTLS)
			c := f.dial(t)
			defer c.Close()
			reader := bufio.NewReader(c)
			oldOwner := transferKeepOwner(t, f.gateway, f.old.Name)
			nextOwner := transferKeepOwner(t, f.gateway, f.next.Name)
			first := f.send(t, c, reader, http.MethodGet, "/old/first", "")
			old := transferKeepActiveLease(t, oldOwner)
			_, acceptedTLS := old.connection.conn.(*tls.Conn)
			if acceptedTLS != useTLS {
				t.Fatal("accepted TLS connection was hidden behind an adapter")
			}
			f.firstOnce.Do(func() { close(f.firstRelease) })
			transferKeepVector(t, first, 200)
			transferKeepEnded(t, old)

			holdStart := time.Now()
			next := f.send(t, c, reader, http.MethodGet, "/new/hold", "")
			current := transferKeepActiveLease(t, nextOwner)
			if current == old || current.connection != old.connection {
				t.Fatal("same accepted TCP/TLS connection did not get a distinct lease")
			}
			old.Abort("http_transfer_total_timeout")
			old.Abort("http_transfer_aborted")
			select {
			case <-current.endDone:
				t.Fatal("old callback ended the newer lease")
			default:
			}
			// A sibling uses a separate raw connection while the newer lease is
			// deliberately still active; it must remain independently usable.
			sibling := f.dial(t)
			transferKeepVector(t, f.send(t, sibling, bufio.NewReader(sibling), http.MethodGet, "/short/quick", ""), 200)
			sibling.Close()
			transferKeepVector(t, next, 200)
			holdElapsed := time.Since(holdStart)
			if holdElapsed < 35*time.Second {
				t.Fatal("new lease did not cross the retired lease's five-second deadline")
			}
			transferKeepEnded(t, current)
			transferKeepVector(t, f.send(t, c, reader, http.MethodGet, "/short/quick", ""), 200)
			transferKeepVector(t, f.send(t, c, reader, http.MethodGet, "/old/quick", ""), 200)

			res := f.send(t, c, reader, http.MethodGet, "/site/", "")
			body, err := io.ReadAll(io.LimitReader(res.Body, transferWireBuffer))
			res.Body.Close()
			etag := res.Header.Get("ETag")
			if err != nil || res.StatusCode != 200 || string(body) != "<h1>Public fixture</h1>" || etag == "" || res.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("same connection static/cache transition failed")
			}
			for _, tc := range []struct {
				method, headers string
				status, bytes   int
			}{
				{http.MethodHead, "", 200, 0},
				{http.MethodGet, "Range: bytes=0-3\r\n", 206, 4},
				{http.MethodGet, "If-None-Match: " + etag + "\r\n", 304, 0},
			} {
				res := f.send(t, c, reader, tc.method, "/site/", tc.headers)
				d := transferWireRead(res.Body, transferWireBuffer)
				res.Body.Close()
				if res.StatusCode != tc.status || d.Err != nil || d.Bytes != int64(tc.bytes) || res.Header.Get("Cache-Control") != "no-store" {
					t.Fatal("same connection static HEAD/Range/conditional regression")
				}
			}
			beforeLocal := f.upstreamRequests.Load()
			res = f.send(t, c, reader, http.MethodGet, "/old/.happy-auth/login", "")
			_, err = io.Copy(io.Discard, io.LimitReader(res.Body, transferWireBuffer))
			res.Body.Close()
			if err != nil || res.StatusCode != 404 || f.upstreamRequests.Load() != beforeLocal {
				t.Fatal("local rejection dispatched or poisoned the raw connection")
			}

			pipeline := "GET /old/pipeline HTTP/1.1\r\nHost: " + f.old.HTTPHost + "\r\n\r\nGET /new/pipeline-next HTTP/1.1\r\nHost: " + f.old.HTTPHost + "\r\n\r\n"
			if _, err = io.WriteString(c, pipeline); err != nil {
				t.Fatal(err)
			}
			res, err = http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-f.pipeEntered:
			case <-time.After(time.Second):
				t.Fatal("first pipeline request not controlled")
			}
			pipeLease := transferKeepActiveLease(t, oldOwner)
			select {
			case <-f.pipeNext:
				t.Fatal("pre-sent pipeline bytes crossed the active lease")
			case <-time.After(50 * time.Millisecond):
			}
			f.pipeOnce.Do(func() { close(f.pipeRelease) })
			transferKeepVector(t, res, 200)
			transferKeepEnded(t, pipeLease)
			res, err = http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal("second pre-sent pipeline response", err)
			}
			transferKeepVector(t, res, 200)
			select {
			case <-f.pipeNext:
			default:
				t.Fatal("second pre-sent request never dispatched")
			}
			beforeHeader := f.upstreamRequests.Load()
			if err = c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			_, err = fmt.Fprintf(c, "GET /old/quick HTTP/1.1\r\nHost: %s\r\nX-Partial: ", f.old.HTTPHost)
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.CopyBuffer(io.Discard, io.LimitReader(reader, 4096), make([]byte, transferWireBuffer))
			elapsed := time.Since(start)
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() || elapsed < 4500*time.Millisecond || elapsed > 7500*time.Millisecond || f.upstreamRequests.Load() != beforeHeader {
				t.Fatalf("next partial header inherited a transfer budget: elapsed=%s error=%T", elapsed, err)
			}
			// A peer EOF can race net/http's deferred ConnState notification.
			// Wait for that actual hook before asserting Idle-to-Closed counts;
			// never synthesize a hook call or compete for Completion.
			closedDeadline := time.Now().Add(time.Second)
			closed := false
			for time.Now().Before(closedDeadline) {
				old.connection.mu.Lock()
				closed = old.connection.state == http.StateClosed
				old.connection.mu.Unlock()
				if closed {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if !closed {
				t.Fatal("real accepted connection did not cross Closed barrier")
			}
			for _, owner := range []*forward{oldOwner, nextOwner} {
				d := owner.httpDiagnostics()
				owner.mu.Lock()
				remaining := len(owner.httpTransfers)
				owner.mu.Unlock()
				if d.Failures != 0 || d.Code == "http_transfer_completion_unverified" || remaining != 0 {
					t.Fatal("retired/Idle-to-Closed lease polluted later traffic", d.Code, d.Failures, remaining)
				}
			}
			t.Logf("sourceID=%s acceptedTLS=%t oneRawConnection=true distinctLease=true staleAbortIsolation=true newerResponseElapsed=%s siblingHealthy=true staticHEADRangeConditionalNoStore=true localRejectNoDispatch=true pipelineBarrier=true realClosedBarrier=true nextPartialHeader=%s", transferWireOrdinarySource, useTLS, holdElapsed, elapsed)
		})
	}
}

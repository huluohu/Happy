package core

import (
	"bufio"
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

// These vectors catch callback-order attribution: every terminal entry point
// must prefer the earliest expired applicable deadline, with total winning a
// tie. Synthetic past deadlines only exercise arbitration, not socket budgets.
func TestHTTPTransferDeadlineArbitration(t *testing.T) {
	for _, entry := range []string{"http_transfer_request_canceled", "http_transfer_aborted", "", "upstream_timeout", "upstream_unavailable", "http_transfer_incomplete_upload", "http_transfer_total_timeout", "http_transfer_upload_timeout", "end", "EOF"} {
		for _, tc := range []struct {
			name          string
			upload, total time.Duration
			want          string
		}{
			{"upload expired", -time.Second, time.Second, "http_transfer_upload_timeout"},
			{"both expired upload earlier", -2 * time.Second, -time.Second, "http_transfer_upload_timeout"},
			{"coincident deadlines", -time.Second, -time.Second, "http_transfer_total_timeout"},
		} {
			t.Run(entry+"/"+tc.name, func(t *testing.T) {
				h := newTransferHarness(t)
				_, l := h.begin(t, io.NopCloser(strings.NewReader("")))
				l.uploadWatch.stopAndWait()
				l.totalWatch.stopAndWait()
				now := time.Now()
				l.connection.mu.Lock()
				l.uploadDeadline, l.totalDeadline = now.Add(tc.upload), now.Add(tc.total)
				l.connection.mu.Unlock()
				switch entry {
				case "end":
					h.server.ConnState(h.conn, http.StateIdle)
				case "EOF":
					code(t, l.observeEOF(), tc.want)
				case "http_transfer_upload_timeout":
					l.abort(entry, true, false)
				default:
					l.Abort(entry)
				}
				h.server.ConnState(h.conn, http.StateClosed)
				transferResult(t, l, tc.want, false)
				if l.UploadComplete() {
					t.Fatal("expired upload was granted EOF")
				}
			})
		}
	}
	t.Run("completed upload cannot win over total", func(t *testing.T) {
		h := newTransferHarness(t)
		_, l := h.begin(t, http.NoBody)
		l.totalWatch.stopAndWait()
		l.connection.mu.Lock()
		l.uploadDeadline = time.Now().Add(-2 * time.Second)
		l.totalDeadline = time.Now().Add(-time.Second)
		l.connection.mu.Unlock()
		l.Abort("upstream_unavailable")
		h.server.ConnState(h.conn, http.StateClosed)
		transferResult(t, l, "http_transfer_total_timeout", false)
	})
}

// A true pre-deadline cause remains itself, even when a later timeout, fallback,
// EOF or end hook observes expired deadlines. The first established cause wins.
func TestHTTPTransferDeadlinePreservesEarlierCause(t *testing.T) {
	for _, cause := range []string{"http_transfer_aborted", "http_transfer_request_canceled", "upstream_timeout", "upstream_unavailable", "http_transfer_incomplete_upload"} {
		t.Run(cause, func(t *testing.T) {
			h := newTransferHarness(t)
			_, l := h.begin(t, io.NopCloser(strings.NewReader("unread")))
			l.uploadWatch.stopAndWait()
			l.totalWatch.stopAndWait()
			if !time.Now().Before(l.uploadDeadline) {
				t.Fatal("fixture did not act before its real deadline")
			}
			l.Abort(cause)
			l.connection.mu.Lock()
			l.uploadDeadline = time.Now().Add(-2 * time.Second)
			l.totalDeadline = time.Now().Add(-time.Second)
			l.connection.mu.Unlock()
			l.Abort("http_transfer_total_timeout")
			l.abort("http_transfer_upload_timeout", true, false)
			code(t, l.observeEOF(), cause)
			l.FinishHandler(false)
			h.server.ConnState(h.conn, http.StateClosed)
			transferResult(t, l, cause, false)
			if h.conn.closes.Load() != 1 {
				t.Fatalf("terminal close count = %d, want 1", h.conn.closes.Load())
			}
		})
	}
}

// Only callback execution is held. The lease deadlines and actual accepted
// socket read/write deadlines are untouched. The wire must terminate before
// the callback is released; Task3 remains the sole Completion receiver.
func transferHoldDeadlineCallback(t *testing.T, l *httpTransferLease, upload bool) *transferWireGate {
	t.Helper()
	c := l.connection
	c.mu.Lock()
	watch, deadline := l.totalWatch, l.totalDeadline
	if upload {
		watch, deadline = l.uploadWatch, l.uploadDeadline
	}
	c.mu.Unlock()
	watch.stopAndWait()
	gate := &transferWireGate{release: make(chan struct{})}
	t.Cleanup(gate.open)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != l || l.ending || l.reason != "" || !time.Now().Before(deadline) {
		t.Fatal("deadline fixture was not installed on a live pre-deadline lease")
	}
	replacement := newHTTPTransferTimer(deadline, func() {
		<-gate.release
		if upload {
			l.abort("http_transfer_upload_timeout", true, false)
		} else {
			l.Abort("http_transfer_total_timeout")
		}
	})
	if upload {
		l.uploadWatch = replacement
	} else {
		l.totalWatch = replacement
	}
	return gate
}

func TestHTTPTransferDeadlineDelayedCallbackWire(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		for _, phase := range []string{"upload", "total"} {
			t.Run(fmt.Sprintf("%s-tls-%t", phase, useTLS), func(t *testing.T) {
				entered := make(chan struct{}, 1)
				var dispatches atomic.Int32
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					dispatches.Add(1)
					entered <- struct{}{}
					if phase == "upload" {
						_, _ = io.Copy(io.Discard, r.Body)
						return
					}
					// A bounded, paced response reaches a real socket write after
					// the total deadline, independently of the held timer callback.
					w.Header().Set("Content-Length", "1048576")
					w.Header().Set("Content-Type", "text/event-stream")
					var payload [1024]byte
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					for i := 0; i < 1024; i++ {
						if _, err := w.Write(payload[:]); err != nil {
							return
						}
						w.(http.Flusher).Flush()
						select {
						case <-ticker.C:
						case <-r.Context().Done():
							return
						}
					}
				}))
				t.Cleanup(up.Close)
				var clientTLS *tls.Config
				f := boundedProxyFixture(t, strings.TrimPrefix(up.URL, "http://"), false, nil, func(f *forward) {
					if !useTLS {
						return
					}
					public, key := frontendNamedMaterial(t, "business.test")
					pair, err := tls.X509KeyPair(public, key)
					if err != nil {
						t.Fatal(err)
					}
					roots := x509.NewCertPool()
					if !roots.AppendCertsFromPEM(public) {
						t.Fatal("owned deadline root")
					}
					f.l = tls.NewListener(f.l, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
					clientTLS = &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
				})
				c, err := net.DialTimeout("tcp4", f.address(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err = c.SetDeadline(time.Now().Add(7 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if clientTLS != nil {
					secure := tls.Client(c, clientTLS)
					if err = secure.Handshake(); err != nil {
						t.Fatal(err)
					}
					c = secure
				}
				method, headers, body := "GET", "", ""
				if phase == "upload" {
					method, headers, body = "POST", "Content-Length: 1000000\r\n", "x"
				}
				if _, err = fmt.Fprintf(c, "%s / HTTP/1.1\r\nHost: %s\r\n%s\r\n%s", method, f.address(), headers, body); err != nil {
					t.Fatal(err)
				}
				select {
				case <-entered:
				case <-time.After(time.Second):
					t.Fatal("real upstream admission missing")
				}
				l := transferKeepActiveLease(t, f)
				if _, acceptedTLS := l.connection.conn.(*tls.Conn); acceptedTLS != useTLS {
					t.Fatal("accepted TLS identity changed")
				}
				gate := transferHoldDeadlineCallback(t, l, phase == "upload")
				defer gate.open()
				deadline, want := l.totalDeadline, "http_transfer_total_timeout"
				if phase == "upload" {
					deadline, want = l.uploadDeadline, "http_transfer_upload_timeout"
				}
				response, readErr := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
				if response != nil {
					_, readErr = io.Copy(io.Discard, response.Body)
					response.Body.Close()
				}
				ended := time.Now()
				gate.open()
				if readErr == nil {
					t.Fatal("incomplete wire transfer unexpectedly completed")
				}
				if timeout, ok := readErr.(net.Error); ok && timeout.Timeout() {
					t.Fatal("client safety timeout fired instead of real socket enforcement")
				}
				if ended.Before(deadline) || ended.Sub(deadline) > 1500*time.Millisecond {
					t.Fatal("wire termination missed actual policy deadline", ended.Sub(deadline))
				}
				transferAwaitEnded(t, l)
				d := boundedWaitDiagnostic(t, f, want)
				responses := uint64(0)
				if phase == "total" {
					responses = 1
				}
				if d.Failures != 1 || d.Responses != responses || d.Rejected != 0 || dispatches.Load() != 1 || l.UploadComplete() != (phase == "total") {
					t.Fatalf("deadline attribution/counters/EOF: %+v dispatches=%d EOF=%t", d, dispatches.Load(), l.UploadComplete())
				}
				t.Logf("actualTLS=%t phase=%s wireEndError=%T deadlineLateness=%s diagnostic=%s failures=%d dispatches=%d", useTLS, phase, readErr, ended.Sub(deadline), d.Code, d.Failures, dispatches.Load())
			})
		}
	}
}

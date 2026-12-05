package core

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Owned HTTP/1.1 listeners only. No external resolver or upstream is used.
func textRuntimeFixture(t *testing.T, edit func(*Spec)) (*forward, *sharedHTTPListener) {
	t.Helper()
	h, err := newSharedHTTPListener("127.0.0.1:0", make(chan struct{}, 16))
	if err != nil {
		t.Fatal("owned listener setup", err)
	}
	t.Cleanup(h.failed)
	s := textSpecFixture()
	s.Listen = h.listener.Addr().String()
	s.Enabled = true
	s.HTTPText.Body = "constant UTF-8 世界\n"
	if edit != nil {
		edit(&s)
	}
	f := textForwardFixture(t, h, s)
	return f, h
}
func textForwardFixture(t *testing.T, h *sharedHTTPListener, s Spec) *forward {
	t.Helper()
	f := &forward{spec: copySpec(s), kind: "http", shared: h, conns: map[net.Conn]bool{}}
	f.l = &httpRuleListener{group: h, owner: f}
	var err error
	f.server, err = f.httpServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	if f.transport != nil || f.transferTransport != nil || f.backendDNS != nil || f.backendPool != nil {
		t.Fatal("text allocated an outbound transport or backend")
	}
	h.refs[f] = true
	return f
}
func textRequest(f *forward, method, path string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.Host = f.spec.Listen
	r.RemoteAddr = "127.0.0.1:1234"
	return r
}
func textClient(t *testing.T) *http.Client {
	transport := &http.Transport{Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}
func assertTextHeaders(t *testing.T, h http.Header, status, want, length int) {
	t.Helper()
	if status != want || h.Get("Content-Type") != "text/plain; charset=utf-8" || h.Get("Content-Length") != strconv.Itoa(length) || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("text status or fixed framing headers differ", status, want, h)
	}
	for _, name := range []string{"ETag", "Last-Modified", "Content-Encoding", "Accept-Ranges", "Location", "Access-Control-Allow-Origin", "Trailer", "Transfer-Encoding"} {
		if h.Get(name) != "" {
			t.Fatal("unexpected response header", name)
		}
	}
}
func TestHTTPTextWireResponse(t *testing.T) {
	for _, status := range []int{200, 400, 403, 404, 410, 429, 500, 502, 503, 504} {
		for _, empty := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/empty=%v", status, empty), func(t *testing.T) {
				f, h := textRuntimeFixture(t, func(s *Spec) {
					s.HTTPText.Status = status
					s.HTTPText.Body = "世界🙂 ${value} {PATH} {{literal}} %s <script>literal</script>\n"
					if empty {
						s.HTTPText.Body = ""
					}
					s.HTTPResponseHeaders = []HTTPResponseHeader{{Name: "X-Public-Label", Value: "constant"}}
				})
				h.publish([]httpRoute{{spec: f.spec, forward: f}})
				r, _ := http.NewRequest("GET", "http://"+f.spec.Listen+"/?ignored=%ZZ-QUERY_SENTINEL", nil)
				r.Header.Set("Range", "bytes=0-1")
				r.Header.Set("If-None-Match", "*")
				r.Header.Set("If-Modified-Since", time.Now().Format(http.TimeFormat))
				res, err := textClient(t).Do(r)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil || !bytes.Equal(body, []byte(f.spec.HTTPText.Body)) {
					t.Fatal("configured byte representation differs", err, len(body))
				}
				assertTextHeaders(t, res.Header, res.StatusCode, status, len(body))
				if res.Header.Get("X-Public-Label") != "constant" || len(res.TransferEncoding) != 0 {
					t.Fatal("custom header or framing differs")
				}
				d := textWaitTerminal(t, f)
				if d.Code != "http_text_response" || d.Responses != 1 || d.Failures != 0 {
					t.Fatal("configured status misclassified", d)
				}
			})
		}
	}
}
func TestHTTPTextHEADFraming(t *testing.T) {
	for _, status := range []int{200, 503} {
		for _, path := range []string{"/", "/bad%2fpath"} {
			t.Run(fmt.Sprintf("%d/%s", status, path), func(t *testing.T) {
				f, h := textRuntimeFixture(t, func(s *Spec) { s.HTTPText.Status = status })
				h.publish([]httpRoute{{spec: f.spec, forward: f}})
				c, err := net.Dial("tcp4", f.spec.Listen)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				fmt.Fprintf(c, "HEAD %s HTTP/1.1\r\nHost: %s\r\n\r\nGET / HTTP/1.1\r\nHost: %s\r\n\r\n", path, f.spec.Listen, f.spec.Listen)
				reader := bufio.NewReader(c)
				head, err := http.ReadResponse(reader, &http.Request{Method: "HEAD"})
				if err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(head.Body)
				head.Body.Close()
				if err != nil || len(b) != 0 {
					t.Fatal("HEAD emitted bytes")
				}
				want := status
				if path != "/" {
					want = 400
				}
				if head.StatusCode != want {
					t.Fatal("HEAD status", head.StatusCode, want)
				}
				get, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
				if err != nil {
					t.Fatal("HEAD bled into GET", err)
				}
				b, err = io.ReadAll(get.Body)
				get.Body.Close()
				if err != nil || get.StatusCode != status || string(b) != f.spec.HTTPText.Body {
					t.Fatal("keep-alive GET failed", err)
				}
			})
		}
	}
}

type textUnreadBody struct{ reads int }

func (b *textUnreadBody) Read([]byte) (int, error) { b.reads++; return 0, errors.New("must not read") }
func (*textUnreadBody) Close() error               { return nil }
func TestHTTPTextRequestBoundary(t *testing.T) {
	cases := []struct {
		name, method, path, code string
		status                   int
		edit                     func(*http.Request)
	}{
		{"absolute", "GET", "http://example.test/", "invalid_proxy_request", 400, nil},
		{"host", "GET", "/", "invalid_proxy_request", 400, func(r *http.Request) { r.Host = "wrong.test:80" }},
		{"traversal", "GET", "/%2e%2e/a", "invalid_proxy_path", 400, nil},
		{"encoded-slash", "GET", "/a%2fb", "invalid_proxy_path", 400, nil},
		{"malformed-raw", "GET", "/ok", "invalid_proxy_path", 400, func(r *http.Request) { r.URL.Path = "/%zz" }},
		{"connect", "CONNECT", "/", "connect_unavailable", 405, nil},
		{"method", "POST", "/", "method_unavailable", 405, nil},
		{"options", "OPTIONS", "/", "method_unavailable", 405, nil},
		{"upgrade", "GET", "/", "upgrade_unavailable", 501, func(r *http.Request) { r.Header.Set("Upgrade", "websocket") }},
		{"body", "GET", "/", "http_text_body_denied", 400, func(r *http.Request) { r.ContentLength = 1; r.Header.Set("Expect", "100-continue") }},
		{"chunked", "GET", "/", "http_text_body_denied", 400, func(r *http.Request) { r.ContentLength = -1; r.TransferEncoding = []string{"chunked"} }},
		{"trailer", "GET", "/", "http_text_body_denied", 400, func(r *http.Request) { r.Trailer = http.Header{"X-Trailer": []string{""}} }},
		{"namespace", "GET", "/.happy-auth/login", "404 page not found", 404, nil},
		{"encoded-namespace", "GET", "/%2ehappy-auth/login", "404 page not found", 404, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := textRuntimeFixture(t, func(s *Spec) {
				s.HTTPResponseHeaders = []HTTPResponseHeader{{Name: "X-Public-Label", Value: "constant"}}
			})
			r := textRequest(f, tc.method, tc.path)
			body := &textUnreadBody{}
			r.Body = body
			if tc.edit != nil {
				tc.edit(r)
			}
			w := httptest.NewRecorder()
			f.server.Handler.ServeHTTP(w, r)
			if w.Code != tc.status || w.Body.String() != tc.code+"\n" {
				t.Fatal("request rejection differs", w.Code, tc.status)
			}
			assertTextHeaders(t, w.Header(), w.Code, tc.status, len(tc.code)+1)
			if body.reads != 0 || w.Header().Get("X-Public-Label") != "" {
				t.Fatal("read request body or applied configured headers to rejection")
			}
			if tc.status == 405 && w.Header().Get("Allow") != "GET, HEAD" {
				t.Fatal("missing allowed methods")
			}
			d := f.httpDiagnostics()
			if d.Rejected != 1 || d.Responses != 0 || d.Failures != 0 {
				t.Fatal("rejection classification", d)
			}
		})
	}
	// An Expect client sends no body and must receive a final response, never100.
	f, h := textRuntimeFixture(t, nil)
	h.publish([]httpRoute{{spec: f.spec, forward: f}})
	c, err := net.Dial("tcp4", f.spec.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n", f.spec.Listen)
	res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatal("Expect body was solicited", res.StatusCode)
	}
}

// Synchronized synthetic writer exposes exactly the final-flush boundary.
// It retains no request bytes in errors or diagnostic messages.
type textControlledWriter struct {
	header                    http.Header
	status                    int
	body                      bytes.Buffer
	writes, flushes           int
	short                     bool
	writeErr, flushErr        error
	entered, proceed, aborted chan struct{}
	abortOnce                 sync.Once
	onFlush                   func()
	onAbort                   func()
	aborts                    atomic.Int64
}

func newTextControlledWriter() *textControlledWriter {
	return &textControlledWriter{header: make(http.Header), entered: make(chan struct{}), proceed: make(chan struct{}), aborted: make(chan struct{})}
}
func (w *textControlledWriter) Header() http.Header { return w.header }
func (w *textControlledWriter) WriteHeader(s int) {
	if w.status == 0 {
		w.status = s
	}
}
func (w *textControlledWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	if w.short && len(p) > 0 {
		return len(p) - 1, nil
	}
	return w.body.Write(p)
}
func (w *textControlledWriter) FlushError() error {
	w.flushes++
	if w.onFlush != nil {
		w.onFlush()
	}
	close(w.entered)
	select {
	case <-w.proceed:
		return w.flushErr
	case <-w.aborted:
		return errors.New("synthetic aborted flush")
	}
}
func (w *textControlledWriter) SetWriteDeadline(time.Time) error {
	w.aborts.Add(1)
	w.abortOnce.Do(func() { close(w.aborted) })
	if w.onAbort != nil {
		w.onAbort()
	}
	return nil
}
func textAwait(t *testing.T, ch <-chan struct{}, message string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal(message)
	}
}
func textSharedCount(f *forward) int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.httpCancels) }
func textSyntheticStore() *accessLogStore {
	s := &accessLogStore{queue: make(chan accessLogQueued, 128)}
	s.captureVersion.Store(1)
	return s
}

func TestHTTPTextFlushCompletion(t *testing.T) {
	for _, logging := range []bool{false, true} {
		for _, method := range []string{"GET", "HEAD"} {
			for _, empty := range []bool{false, true} {
				for _, rejection := range []string{"", "method", "body"} {
					t.Run(fmt.Sprintf("log=%v/%s/empty=%v/%s", logging, method, empty, rejection), func(t *testing.T) {
						f, _ := textRuntimeFixture(t, func(s *Spec) {
							if empty {
								s.HTTPText.Body = ""
							}
						})
						if logging {
							f.accessLogs = textSyntheticStore()
						}
						r := textRequest(f, method, "/")
						if rejection == "method" {
							r.Method = "POST"
						}
						if rejection == "body" {
							r.ContentLength = 1
						}
						w := newTextControlledWriter()
						done := make(chan struct{})
						go func() { serveHTTPRule(businessAuthWriter{w}, r, httpRoute{spec: f.spec, forward: f}); close(done) }()
						textAwait(t, w.entered, "final flush not called")
						if textSharedCount(f) != 1 {
							t.Fatal("shared owner released before flush")
						}
						d := f.httpDiagnostics()
						if d.Responses+d.Failures+d.Rejected != 0 {
							t.Fatal("observed completion before flush", d)
						}
						close(w.proceed)
						textAwait(t, done, "handler did not finish")
						d = f.httpDiagnostics()
						if d.Failures != 0 || d.Responses+d.Rejected != 1 || textSharedCount(f) != 0 || w.aborts.Load() != 0 {
							t.Fatal("completion or cleanup order", d)
						}
						if rejection == "" && d.Code != "http_text_response" {
							t.Fatal("configured response not observed")
						}
						if method == "HEAD" && rejection != "method" && w.body.Len() != 0 {
							t.Fatal("HEAD body written")
						}
						length, _ := strconv.Atoi(w.header.Get("Content-Length"))
						if r.Method != "HEAD" && length != w.body.Len() {
							t.Fatal("rejection framing length")
						}
					})
				}
			}
		}
	}
	for _, shape := range []string{"get", "empty", "head"} {
		t.Run("wire-before-handler-return/"+shape, func(t *testing.T) {
			f, h := textRuntimeFixture(t, func(s *Spec) {
				if shape == "empty" {
					s.HTTPText.Body = ""
				}
			})
			method := "GET"
			if shape == "head" {
				method = "HEAD"
			}
			returned, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			original := f.server.Handler
			f.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { original.ServeHTTP(w, r); close(returned); <-release })
			h.publish([]httpRoute{{spec: f.spec, forward: f}})
			c, err := net.Dial("tcp4", f.spec.Listen)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			fmt.Fprintf(c, "%s / HTTP/1.1\r\nHost: %s\r\n\r\n", method, f.spec.Listen)
			res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
			if err != nil {
				t.Fatal("headers depend on finishRequest", err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			expected := f.spec.HTTPText.Body
			if method == "HEAD" {
				expected = ""
			}
			if err != nil || string(body) != expected {
				t.Fatal("body depends on finishRequest", err)
			}
			textAwait(t, returned, "selected handler did not complete")
			if textSharedCount(f) != 1 {
				t.Fatal("wire fixture no longer holds outer owner")
			}
		})
	}
}

type textUnsupportedWriter struct {
	http.ResponseWriter
	deadline *textControlledWriter
}

func (w textUnsupportedWriter) SetWriteDeadline(t time.Time) error {
	return w.deadline.SetWriteDeadline(t)
}
func TestHTTPTextFlushFailure(t *testing.T) {
	for _, logging := range []bool{false, true} {
		for _, kind := range []string{"flush", "short", "write", "unsupported"} {
			for _, method := range []string{"GET", "HEAD"} {
				for _, empty := range []bool{false, true} {
					if (kind == "short" || kind == "write") && (method == "HEAD" || empty) {
						continue
					}
					t.Run(fmt.Sprintf("%v/%s/%s/%v", logging, kind, method, empty), func(t *testing.T) {
						f, _ := textRuntimeFixture(t, func(s *Spec) {
							if empty {
								s.HTTPText.Body = ""
							}
						})
						if logging {
							f.accessLogs = textSyntheticStore()
						}
						w := newTextControlledWriter()
						close(w.proceed)
						w.flushErr = errors.New("synthetic final flush failure")
						var out http.ResponseWriter = w
						switch kind {
						case "short":
							w.short = true
						case "write":
							w.writeErr = errors.New("synthetic write failure")
						case "unsupported":
							out = textUnsupportedWriter{ResponseWriter: httptest.NewRecorder(), deadline: w}
						}
						serveHTTPRule(out, textRequest(f, method, "/"), httpRoute{spec: f.spec, forward: f})
						d := f.httpDiagnostics()
						if d.Code != "http_text_write_failed" || d.Failures != 1 || d.Responses != 0 || d.Rejected != 0 || w.aborts.Load() == 0 || textSharedCount(f) != 0 {
							t.Fatal("failure not terminal/aborted", d, w.aborts.Load())
						}
						if w.writes > 1 || w.flushes > 1 {
							t.Fatal("failure retried or appended response")
						}
					})
				}
			}
		}
	}
}

func textWaitTerminal(t *testing.T, f *forward) HTTPDiagnostic {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		d := f.httpDiagnostics()
		if d.Responses+d.Failures+d.Rejected != 0 {
			return d
		}
		if time.Now().After(deadline) {
			t.Fatal("terminal observation absent")
		}
		time.Sleep(time.Millisecond)
	}
}

type textFailingWireFlush struct{ http.ResponseWriter }

func (w textFailingWireFlush) FlushError() error           { return errors.New("synthetic final flush failure") }
func (w textFailingWireFlush) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func TestHTTPTextOwnedSocketFlushFailure(t *testing.T) {
	for _, logging := range []bool{false, true} {
		for _, shape := range []string{"get", "empty", "head"} {
			t.Run(fmt.Sprintf("logging=%v/%s", logging, shape), func(t *testing.T) {
				f, h := textRuntimeFixture(t, func(s *Spec) {
					if shape == "empty" {
						s.HTTPText.Body = ""
					}
				})
				if logging {
					f.accessLogs = textSyntheticStore()
				}
				original := f.server.Handler
				done := make(chan struct{})
				f.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					original.ServeHTTP(textFailingWireFlush{w}, r)
					close(done)
				})
				h.publish([]httpRoute{{spec: f.spec, forward: f}})
				c, err := net.Dial("tcp4", f.spec.Listen)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				method := "GET"
				if shape == "head" {
					method = "HEAD"
				}
				fmt.Fprintf(c, "%s / HTTP/1.1\r\nHost: %s\r\n\r\n", method, f.spec.Listen)
				_, err = http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
				if err == nil {
					t.Fatal("failed flush retained a healthy socket for finishRequest")
				}
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
					t.Fatal("owned socket was not aborted")
				}
				textAwait(t, done, "failed handler did not return")
				d := f.httpDiagnostics()
				if d.Failures != 1 || d.Responses != 0 || d.Code != "http_text_write_failed" {
					t.Fatal("wire failure classification", d)
				}
			})
		}
	}
}
func TestHTTPTextImmutableRuntime(t *testing.T) {
	f, _ := textRuntimeFixture(t, nil)
	body := f.spec.HTTPText.Body
	changed := copySpec(f.spec)
	changed.HTTPText.Body = "different constant"
	changed.HTTPText.Status = 503
	f.setSpec(changed)
	w := httptest.NewRecorder()
	f.server.Handler.ServeHTTP(w, textRequest(f, "GET", "/"))
	if w.Code != 200 || w.Body.String() != body {
		t.Fatal("prepared renderer policy mutated")
	}
}

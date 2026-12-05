package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

type fileReadObserver struct {
	io.ReadCloser
	once    sync.Once
	entered chan<- string
	path    string
}

func (b *fileReadObserver) Read(p []byte) (int, error) {
	b.once.Do(func() { b.entered <- b.path })
	return b.ReadCloser.Read(p)
}
func fileObservedBodies(entered, done chan string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/files") && r.Method == "POST" {
				r.Body = &fileReadObserver{ReadCloser: r.Body, entered: entered, path: r.URL.Path}
				defer func() { done <- r.URL.Path }()
			}
			next.ServeHTTP(w, r)
		})
	}
}
func fileRaw(t *testing.T, f *fileServerFixture, path, media, body string, length int, extra string) *net.TCPConn {
	t.Helper()
	addr, e := net.ResolveTCPAddr("tcp", f.s.host)
	if e != nil {
		t.Fatal(e)
	}
	c, e := net.DialTCP("tcp", nil, addr)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	if e = c.SetReadBuffer(1024); e != nil {
		t.Fatal(e)
	}
	fileWriteRaw(t, c, f, path, media, body, length, extra)
	return c
}

func fileWriteRaw(t *testing.T, c *net.TCPConn, f *fileServerFixture, path, media, body string, length int, extra string) {
	t.Helper()
	_, e := fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s=%s\r\nX-Happy-Session: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n%s\r\n%s", path, f.s.host, f.ts.URL, f.cookie.Name, f.cookie.Value, f.stamp, media, length, extra, body)
	if e != nil {
		t.Fatal(e)
	}
}
func fileWait(t *testing.T, c <-chan string, want string) {
	t.Helper()
	select {
	case got := <-c:
		if got != want {
			t.Fatal("unexpected barrier", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("barrier not reached", want)
	}
}
func fileDrain(c chan string) {
	for {
		select {
		case <-c:
		default:
			return
		}
	}
}
func TestFileHTTPMixedControlBudgetAndIncompleteRefusal(t *testing.T) {
	entered, done := make(chan string, 128), make(chan string, 128)
	f := fileManagementServer(t, fileObservedBodies(entered, done))
	f.initialize(t)
	if v := f.call(t, "GET", "/api/files", nil, ""); v.status != 200 {
		t.Fatal(v.status, string(v.body))
	}
	fileDrain(entered)
	fileDrain(done)
	conns := []*net.TCPConn{}
	for i := 0; i < 8; i++ {
		path := "/api/files/receipt"
		if i%2 == 0 {
			path = "/api/files/initialize/receipt"
		}
		conns = append(conns, fileRaw(t, f, path, "application/json", "{", 128, ""))
		fileWait(t, entered, path)
	}
	for _, path := range []string{"/api/files/receipt", "/api/files/initialize/receipt"} {
		c := fileRaw(t, f, path, "application/json", "", 128, "")
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		res, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "POST"})
		if e != nil {
			t.Fatal("early refusal waited for unread body", e)
		}
		raw, e := io.ReadAll(res.Body)
		res.Body.Close()
		c.Close()
		if e != nil || res.StatusCode != 429 || string(raw) != `{"code":"files_busy"}` || !res.Close {
			t.Fatal("shared control budget", res.StatusCode, string(raw), e)
		}
	}
	fileDrain(done)
	for _, c := range conns {
		c.Close()
	}
	for i := 0; i < 8; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("control did not leave after socket close")
		}
	}
}
func TestFileSlowTwoUploadsRevocationAndControl(t *testing.T) {
	entered, done := make(chan string, 128), make(chan string, 128)
	f := fileManagementServer(t, fileObservedBodies(entered, done))
	job := f.initialize(t)
	other := &fileServerFixture{s: f.s, ts: f.ts}
	other.login(t, "fixture-owner")
	var stages [2]fb.Stage
	for i, session := range []*fileServerFixture{f, other} {
		r := session.json(t, "/api/files/stages", fb.ReserveRequest{Name: fmt.Sprintf("slow-%d.txt", i), Bytes: 1})
		if r.status != 201 || fb.DecodeExact(r.body, &stages[i]) != nil {
			t.Fatal(r.status, string(r.body))
		}
	}
	fileDrain(entered)
	fileDrain(done)
	conns := []*net.TCPConn{}
	for i, session := range []*fileServerFixture{f, other} {
		conns = append(conns, fileRaw(t, session, "/api/files/stages/body", "application/octet-stream", "", 1, "X-Happy-File-Stage: "+stages[i].ID+"\r\n"))
		fileWait(t, entered, "/api/files/stages/body")
	}
	if r := f.call(t, "GET", "/api/files", nil, ""); r.status != 200 {
		t.Fatal("two payloads blocked JSON", r.status, string(r.body))
	}
	if r := f.json(t, "/api/files/initialize/receipt", fb.InitPlanRequest{PlanID: job.PlanID}); r.status != 200 {
		t.Fatal("two payloads blocked initializer control", r.status, string(r.body))
	}
	fileDrain(done)
	for i, session := range []*fileServerFixture{f, other} {
		if r := session.json(t, "/api/logout", struct{}{}); r.status != 200 {
			t.Fatal("independent revocation", r.status, string(r.body))
		}
		fileWait(t, done, "/api/files/stages/body")
		conns[i].Close()
	}
}

type fileKernelWriter struct {
	http.ResponseWriter
	total, expected  int
	tail             chan struct{}
	once             sync.Once
	inWrite, inFlush atomic.Bool
}

func (w *fileKernelWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *fileKernelWriter) Write(p []byte) (int, error) {
	w.total += len(p)
	if w.expected > 0 && w.total == w.expected {
		w.once.Do(func() { close(w.tail) })
	}
	w.inWrite.Store(true)
	n, e := w.ResponseWriter.Write(p)
	w.inWrite.Store(false)
	return n, e
}
func (w *fileKernelWriter) FlushError() error {
	w.inFlush.Store(true)
	e := http.NewResponseController(w.ResponseWriter).Flush()
	w.inFlush.Store(false)
	return e
}
func fileKernelFixture(t *testing.T, expected int) (*fileServerFixture, chan *fileKernelWriter, chan string) {
	observed := make(chan *fileKernelWriter, 4)
	done := make(chan string, 4)
	f := fileManagementServerOptions(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/files/download" {
				tracked := &fileKernelWriter{ResponseWriter: w, expected: expected, tail: make(chan struct{})}
				observed <- tracked
				defer func() { done <- r.URL.Path }()
				next.ServeHTTP(tracked, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, func(c net.Conn, state http.ConnState) {
		// Installed before Start so httptest retains its connection lifecycle owner.
		// Only owned loopback connections, never global/network configuration.
		if state == http.StateNew {
			if tcp, ok := c.(*net.TCPConn); ok {
				_ = tcp.SetWriteBuffer(1024)
			}
		}
	})
	return f, observed, done
}
func fileWaitKernel(t *testing.T, w *fileKernelWriter, done <-chan string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatal("kernel stream completed before cancellation")
		default:
		}
		if w.inWrite.Load() || w.inFlush.Load() {
			time.Sleep(50 * time.Millisecond)
			if w.inWrite.Load() || w.inFlush.Load() {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no actual blocked kernel Write/Flush observed")
}
func TestFileSlowTwoDownloadsRevocationAndControl(t *testing.T) {
	f, observed, done := fileKernelFixture(t, 0)
	f.initialize(t)
	item := f.publish(t, "download.bin", bytes.Repeat([]byte{0x61}, 1<<20), "k-"+strings.Repeat("c", 32))
	body := fmt.Sprintf(`{"fileId":%q,"revision":%d,"sha256":%q}`, item.ID, item.Revision, item.SHA256)
	conns := []*net.TCPConn{}
	for i := 0; i < 2; i++ {
		conns = append(conns, fileRaw(t, f, "/api/files/download", "application/json", body, len(body), ""))
		var w *fileKernelWriter
		select {
		case w = <-observed:
		case <-time.After(3 * time.Second):
			t.Fatal("download not entered")
		}
		fileWaitKernel(t, w, done)
	}
	if r := f.call(t, "GET", "/api/files", nil, ""); r.status != 200 {
		t.Fatal("blocked downloads occupied controls", r.status, string(r.body))
	}
	if r := f.json(t, "/api/logout", struct{}{}); r.status != 200 {
		t.Fatal("logout", r.status, string(r.body))
	}
	for i := 0; i < 2; i++ {
		fileWait(t, done, "/api/files/download")
		conns[i].Close()
	}
}
func TestFileDownloadPureKernelFinalTailRevocation(t *testing.T) {
	const size = 128 << 10
	f, observed, done := fileKernelFixture(t, size)
	f.initialize(t)
	item := f.publish(t, "tail.bin", bytes.Repeat([]byte{0x42}, size), "k-"+strings.Repeat("d", 32))
	body := fmt.Sprintf(`{"fileId":%q,"revision":%d,"sha256":%q}`, item.ID, item.Revision, item.SHA256)
	// Negotiate the bounded receive window before sending the first SYN
	// on Linux. Reducing SO_RCVBUF afterwards does not claw back advertised
	// capacity and can both hide the block and stall the drained prefix.
	c, err := dialFileKernelTail(t.Context(), f.s.host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fileWriteRaw(t, c, f, "/api/files/download", "application/json", body, len(body), "")
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(c, 128)
	res, e := http.ReadResponse(reader, &http.Request{Method: "POST"})
	if e != nil || res.StatusCode != 200 {
		t.Fatal("download header", e)
	}
	if _, e = io.CopyN(io.Discard, res.Body, size-fb.CopyBufferBytes); e != nil {
		t.Fatal("draining prefix", e)
	}
	var w *fileKernelWriter
	select {
	case w = <-observed:
	case <-time.After(3 * time.Second):
		t.Fatal("writer missing")
	}
	select {
	case <-w.tail:
	case <-time.After(3 * time.Second):
		t.Fatal("final block not reached")
	}
	fileWaitKernel(t, w, done)
	if r := f.json(t, "/api/logout", struct{}{}); r.status != 200 {
		t.Fatal("tail revocation", r.status, string(r.body))
	}
	fileWait(t, done, "/api/files/download")
	c.Close()
	t.Log("Observed a blocked real kernel Write/Flush after the final bounded block began. Cancellation exited it. Already queued bytes cannot be recalled; browser receipt/saving was not verified.")
}

func TestFileTransferIdleAndRequestDeadline(t *testing.T) {
	for _, mode := range []string{"idle", "request"} {
		t.Run(mode, func(t *testing.T) {
			entered, done := make(chan string, 32), make(chan string, 32)
			f := fileManagementServer(t, func(next http.Handler) http.Handler {
				observed := fileObservedBodies(entered, done)(next)
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if mode == "request" && r.URL.Path == "/api/files/stages/body" {
						ctx, cancel := context.WithTimeout(r.Context(), 250*time.Millisecond)
						defer cancel()
						r = r.WithContext(ctx)
					}
					observed.ServeHTTP(w, r)
				})
			})
			f.initialize(t)
			reply := f.json(t, "/api/files/stages", fb.ReserveRequest{Name: "bounded.txt", Bytes: 1})
			var st fb.Stage
			if reply.status != 201 || fb.DecodeExact(reply.body, &st) != nil {
				t.Fatal(reply.status, string(reply.body))
			}
			fileDrain(entered)
			fileDrain(done)
			start := time.Now()
			c := fileRaw(t, f, "/api/files/stages/body", "application/octet-stream", "", 1, "X-Happy-File-Stage: "+st.ID+"\r\n")
			fileWait(t, entered, "/api/files/stages/body")
			limit := 12 * time.Second
			if mode == "request" {
				limit = 2 * time.Second
			}
			select {
			case path := <-done:
				if path != "/api/files/stages/body" {
					t.Fatal(path)
				}
			case <-time.After(limit):
				t.Fatal("transfer deadline did not interrupt body")
			}
			if mode == "idle" && time.Since(start) < 9*time.Second {
				t.Fatal("idle transfer used a shorter control deadline")
			}
			c.Close()
			if v := f.call(t, "GET", "/api/files", nil, ""); v.status != 200 {
				t.Fatal("deadline left store blocked", v.status, string(v.body))
			}
		})
	}
}

type fileDeadlineWriter struct {
	http.ResponseWriter
	mu          sync.Mutex
	read, write time.Time
}

func (w *fileDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *fileDeadlineWriter) SetReadDeadline(d time.Time) error {
	w.mu.Lock()
	w.read = d
	w.mu.Unlock()
	return http.NewResponseController(w.ResponseWriter).SetReadDeadline(d)
}
func (w *fileDeadlineWriter) SetWriteDeadline(d time.Time) error {
	w.mu.Lock()
	w.write = d
	w.mu.Unlock()
	return http.NewResponseController(w.ResponseWriter).SetWriteDeadline(d)
}
func TestFileTransferRestoresKeepAliveDeadlines(t *testing.T) {
	done := make(chan *fileDeadlineWriter, 1)
	f := fileManagementServer(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/files/download" {
				observed := &fileDeadlineWriter{ResponseWriter: w}
				next.ServeHTTP(observed, r)
				done <- observed
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	f.initialize(t)
	item := f.publish(t, "keepalive.txt", []byte("synthetic bytes"), "k-"+strings.Repeat("e", 32))
	raw := fmt.Sprintf(`{"fileId":%q,"revision":%d,"sha256":%q}`, item.ID, item.Revision, item.SHA256)
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/files/download", strings.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", f.ts.URL)
	req.Header.Set("X-Happy-Session", f.stamp)
	req.AddCookie(f.cookie)
	var previous net.Conn
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { previous = info.Conn }}))
	if r := f.send(t, req); r.status != 200 || string(r.body) != "synthetic bytes" {
		t.Fatal(r.status, string(r.body))
	}
	var writer *fileDeadlineWriter
	select {
	case writer = <-done:
	case <-time.After(time.Second):
		t.Fatal("download teardown pending")
	}
	writer.mu.Lock()
	read, write := time.Until(writer.read), time.Until(writer.write)
	writer.mu.Unlock()
	if read < 9*time.Second || read > 10*time.Second || write < 14*time.Second || write > 15*time.Second {
		t.Fatal("ordinary deadlines not restored", read, write)
	}
	next, _ := http.NewRequest("GET", f.ts.URL+"/api/state", nil)
	next.AddCookie(f.cookie)
	next.Header.Set("X-Happy-Session", f.stamp)
	var reused bool
	next = next.WithContext(httptrace.WithClientTrace(next.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused && info.Conn == previous }}))
	if r := f.send(t, next); r.status != 200 || !reused {
		t.Fatal("following JSON did not reuse healthy connection", r.status, reused)
	}
}

type fileOpaqueWriter struct{ http.ResponseWriter }

func TestFileTransferUnsupportedDeadlineRefuses(t *testing.T) {
	f := fileManagementServer(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/files/download" {
				next.ServeHTTP(fileOpaqueWriter{w}, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	f.initialize(t)
	item := f.publish(t, "opaque.txt", []byte("synthetic"), "k-"+strings.Repeat("f", 32))
	r := f.json(t, "/api/files/download", fb.DownloadRequest{FileID: item.ID, Revision: item.Revision, SHA256: item.SHA256})
	if r.status != 503 || string(r.body) != `{"code":"files_storage_unavailable"}` || r.header.Get("Content-Disposition") != "" {
		t.Fatal("unbounded transfer admitted", r.status, string(r.body))
	}
}
func TestFileHTTPInitializerIncompleteEarlyRefusal(t *testing.T) {
	f := fileManagementServer(t, nil)
	for _, tc := range []struct {
		path, media, extra string
		status             int
	}{{"/api/files/initialize/unknown", "application/json", "", 404}, {"/api/files/initialize/preview", "text/plain", "", 415}, {"/api/files/initialize/preview", "application/json", "Range: bytes=0-1\r\n", 416}, {"/api/files/initialize/preview", "application/json", "X-Happy-Session: wrong\r\n", 401}} {
		c := fileRaw(t, f, tc.path, tc.media, "", 128, tc.extra)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		res, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "POST"})
		if e != nil {
			t.Fatal("initializer refusal drained unread body", e)
		}
		raw, e := io.ReadAll(res.Body)
		res.Body.Close()
		c.Close()
		if e != nil || res.StatusCode != tc.status || !res.Close || len(raw) > 1024 {
			t.Fatal(res.StatusCode, string(raw), e)
		}
	}
}

// A pre-handler identity check would queue all three requests on s.mu instead
// of refusing the one beyond the handler's two admitted payloads.
func TestFileHTTPPayloadAdmissionBeforeSessionLock(t *testing.T) {
	entered := make(chan string, 3)
	f := fileManagementServer(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/files/download" {
				entered <- r.URL.Path
			}
			next.ServeHTTP(w, r)
		})
	})
	f.initialize(t)
	const payload = "synthetic admission bytes"
	item := f.publish(t, "admission.txt", []byte(payload), "k-"+strings.Repeat("8", 32))
	body := fmt.Sprintf(`{"fileId":%q,"revision":%d,"sha256":%q}`, item.ID, item.Revision, item.SHA256)
	type response struct {
		status int
		body   string
		closed bool
		err    error
	}
	replies := make(chan response, 3)
	f.s.mu.Lock()
	locked := true
	defer func() {
		if locked {
			f.s.mu.Unlock()
		}
	}()
	for i := 0; i < 3; i++ {
		c := fileRaw(t, f, "/api/files/download", "application/json", body, len(body), "")
		go func() {
			res, e := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "POST"})
			if e != nil {
				replies <- response{err: e}
				return
			}
			raw, e := io.ReadAll(res.Body)
			res.Body.Close()
			replies <- response{res.StatusCode, string(raw), res.Close, e}
		}()
		// Prove each real request reached the server while this test owns s.mu.
		fileWait(t, entered, "/api/files/download")
	}
	select {
	case v := <-replies:
		if v.err != nil || v.status != 429 || v.body != `{"code":"files_busy"}` || !v.closed {
			t.Fatal("payload excess was not refused before authorization", v)
		}
	case <-time.After(time.Second):
		t.Fatal("payload admission queued behind the held session lock")
	}
	f.s.mu.Unlock()
	locked = false
	for i := 0; i < 2; i++ {
		select {
		case v := <-replies:
			if v.err != nil || v.status != 200 || v.body != payload || v.closed {
				t.Fatal("admitted payload failed after session-lock release", v)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("admitted payload did not finish")
		}
	}
}

func TestFileHTTPPayloadStrictAuthorityBoundary(t *testing.T) {
	f := fileManagementServer(t, nil)
	f.initialize(t)
	for _, path := range []string{"/api/files/stages/body", "/api/files/download"} {
		for _, failure := range []string{"missing-stamp", "wrong-stamp", "duplicate-stamp", "missing-cookie", "duplicate-cookie", "host", "origin"} {
			t.Run(path+"/"+failure, func(t *testing.T) {
				req, _ := http.NewRequest("POST", f.ts.URL+path, strings.NewReader(""))
				req.Header.Set("Origin", f.ts.URL)
				req.Header.Set("Content-Type", "application/json")
				if path == "/api/files/stages/body" {
					req.Header.Set("Content-Type", "application/octet-stream")
				}
				req.Header.Set("X-Happy-Session", f.stamp)
				req.AddCookie(f.cookie)
				code := "files_forbidden"
				switch failure {
				case "missing-stamp":
					req.Header.Del("X-Happy-Session")
				case "wrong-stamp":
					req.Header.Set("X-Happy-Session", "wrong")
				case "duplicate-stamp":
					req.Header.Add("X-Happy-Session", f.stamp)
				case "missing-cookie":
					req.Header.Del("Cookie")
				case "duplicate-cookie":
					req.AddCookie(f.cookie)
				case "host":
					req.Host = "other.invalid"
					code = "host_denied"
				case "origin":
					req.Header.Set("Origin", "http://other.invalid")
					code = "origin_denied"
				}
				v := f.send(t, req)
				if v.status != 403 || string(v.body) != `{"code":"`+code+`"}` || v.header.Get("Content-Disposition") != "" {
					t.Fatal("payload authority boundary", v.status, string(v.body))
				}
			})
		}
	}
}

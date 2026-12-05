package filebrowser_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

const httpOrigin = "http://127.0.0.1:49152"

func httpHandler(t *testing.T, s *fb.Store) http.Handler {
	t.Helper()
	h, e := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) { return access("owner", "epoch", "session"), nil })
	if e != nil {
		t.Fatal(e)
	}
	return h
}
func httpRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:49152"
	if method != "GET" {
		r.Header.Set("Origin", httpOrigin)
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}
func httpCall(t *testing.T, h http.Handler, method, path, body string, status int, out any) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httpRequest(method, path, body))
	if w.Code != status {
		t.Fatalf("%s %s: status %d body %s, want %d", method, path, w.Code, w.Body, status)
	}
	if out != nil {
		if e := fb.DecodeExact(w.Body.Bytes(), out); e != nil {
			t.Fatalf("invalid response %q: %v", w.Body, e)
		}
	}
	return w
}
func httpJSON(v any) string {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return string(b)
}
func assertHTTPError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var e fb.ErrorResponse
	if w.Code != status || fb.DecodeExact(w.Body.Bytes(), &e) != nil || e.Code != code {
		t.Fatalf("got %d %q, want %d %s", w.Code, w.Body, status, code)
	}
	if len(w.Body.Bytes()) > 1024 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unbounded/uncacheable error: %v", w.Header())
	}
}

// Removing exact route, method, raw-body or media validation must refuse no longer.
func TestHTTPClosedControlBoundary(t *testing.T) {
	s, _, _ := opened(t)
	h := httpHandler(t, s)
	tests := []struct {
		name, method, path, body, header, value string
		status                                  int
		code                                    string
	}{
		{"unknown", "GET", "/api/files/other", "", "", "", 404, "files_not_found"},
		{"initializer", "POST", "/api/files/initialize/preview", "{\"version\":0}", "", "", 404, "files_not_found"},
		{"slash", "GET", "/api/files/", "", "", "", 404, "files_not_found"},
		{"query", "GET", "/api/files?x=1", "", "", "", 400, "files_invalid"},
		{"empty-query", "GET", "/api/files?", "", "", "", 400, "files_invalid"},
		{"escape", "GET", "/api/%66iles", "", "", "", 400, "files_invalid"},
		{"head", "HEAD", "/api/files", "", "", "", 405, "files_method"},
		{"post-list", "POST", "/api/files", "{}", "", "", 405, "files_method"},
		{"get-reserve", "GET", "/api/files/stages", "", "", "", 405, "files_method"},
		{"get-body", "GET", "/api/files", "{}", "", "", 400, "files_invalid"},
		{"wrong-origin", "POST", "/api/files/stages", "{}", "Origin", "http://evil.invalid", 403, "files_forbidden"},
		{"cross-site", "GET", "/api/files", "", "Sec-Fetch-Site", "cross-site", 403, "files_forbidden"},
		{"encoding", "POST", "/api/files/stages", "{}", "Content-Encoding", "gzip", 415, "files_media"},
		{"range", "GET", "/api/files", "", "Range", "bytes=0-1", 416, "files_range"},
		{"if-range", "POST", "/api/files/stages", "{}", "If-Range", "x", 416, "files_range"},
		{"trailer", "POST", "/api/files/stages", "{}", "Trailer", "X-Test", 400, "files_invalid"},
		{"media", "POST", "/api/files/stages", "{}", "Content-Type", "text/plain", 415, "files_media"},
		{"charset", "POST", "/api/files/stages", "{}", "Content-Type", "application/json; charset=latin1", 415, "files_media"},
		{"extra-media", "POST", "/api/files/stages", "{}", "Content-Type", "application/json; charset=utf-8; q=1", 415, "files_media"},
		{"missing", "POST", "/api/files/stages", "{\"name\":\"a\"}", "", "", 400, "files_invalid"},
		{"alias", "POST", "/api/files/stages", "{\"Name\":\"a\",\"bytes\":0}", "", "", 400, "files_invalid"},
		{"duplicate", "POST", "/api/files/stages", "{\"name\":\"a\",\"name\":\"b\",\"bytes\":0}", "", "", 400, "files_invalid"},
		{"unknown-key", "POST", "/api/files/stages", "{\"name\":\"a\",\"bytes\":0,\"owner\":\"other\"}", "", "", 400, "files_invalid"},
		{"null", "POST", "/api/files/stages", "{\"name\":null,\"bytes\":0}", "", "", 400, "files_invalid"},
		{"number", "POST", "/api/files/stages", "{\"name\":\"a\",\"bytes\":1.0}", "", "", 400, "files_invalid"},
		{"trailing", "POST", "/api/files/stages", "{\"name\":\"a\",\"bytes\":0} {}", "", "", 400, "files_invalid"},
		{"unicode", "POST", "/api/files/stages", "{\"name\":\"\\ud800\",\"bytes\":0}", "", "", 400, "files_invalid"},
		{"utf8", "POST", "/api/files/stages", "{\"name\":\"\xff\",\"bytes\":0}", "", "", 400, "files_invalid"},
		{"oversize", "POST", "/api/files/stages", strings.Repeat(" ", 4097), "", "", 413, "files_size"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httpRequest(tt.method, tt.path, tt.body)
			if tt.header != "" {
				r.Header.Set(tt.header, tt.value)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			assertHTTPError(t, w, tt.status, tt.code)
		})
	}
	var snap fb.Snapshot
	httpCall(t, h, "GET", "/api/files", "", 200, &snap)
	if len(snap.Stages) != 0 || snap.Version != 0 || snap.Items == nil || snap.Receipts == nil {
		t.Fatalf("rejections changed catalog: %+v", snap)
	}
}
func TestHTTPControlLifecycle(t *testing.T) {
	s, _, a := opened(t)
	h := httpHandler(t, s)
	var st fb.Stage
	httpCall(t, h, "POST", "/api/files/stages", `{"name":"original.dat","bytes":3}`, 201, &st)
	var read fb.Stage
	httpCall(t, h, "POST", "/api/files/stages/read", httpJSON(fb.StageRequest{StageID: st.ID}), 200, &read)
	if read.ID != st.ID || read.Status != "reserved" || read.Bytes != 3 || read.SHA256 != nil {
		t.Fatalf("stage %+v", read)
	}
	if _, e := s.Upload(a.Context(), a, st.ID, bytes.NewReader([]byte{0, 255, 1})); e != nil {
		t.Fatal(e)
	}
	var plan fb.Plan
	httpCall(t, h, "POST", "/api/files/preview", httpJSON(fb.Mutation{Operation: "publish", Version: 0, StageID: st.ID}), 200, &plan)
	var receipt fb.Receipt
	httpCall(t, h, "POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(1)}), 200, &receipt)
	if receipt.Status != "committed" || receipt.PlanID != plan.ID {
		t.Fatalf("receipt %+v", receipt)
	}
	var retained fb.Receipt
	httpCall(t, h, "POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: plan.ID}), 200, &retained)
	if httpJSON(retained) != httpJSON(receipt) {
		t.Fatal("receipt evidence changed")
	}
	var trash fb.Plan
	httpCall(t, h, "POST", "/api/files/preview", httpJSON(fb.Mutation{Operation: "trash", Version: 1, FileID: receipt.FileID, Revision: 1}), 200, &trash)
	var cancelled fb.CancelResult
	httpCall(t, h, "POST", "/api/files/cancel", httpJSON(fb.PlanRequest{PlanID: trash.ID}), 200, &cancelled)
	if !cancelled.Cancelled {
		t.Fatal("cancellation missing")
	}
	httpCall(t, h, "POST", "/api/files/stages", `{"name":"discard.dat","bytes":0}`, 201, &st)
	httpCall(t, h, "POST", "/api/files/stages/cancel", httpJSON(fb.StageRequest{StageID: st.ID}), 200, &cancelled)
	var snap fb.Snapshot
	httpCall(t, h, "GET", "/api/files", "", 200, &snap)
	if len(snap.Items) != 1 || len(snap.Stages) != 0 || len(snap.Receipts) != 1 || snap.Version != 1 {
		t.Fatalf("snapshot %+v", snap)
	}
}
func TestHTTPAuthorityAndUnavailable(t *testing.T) {
	s, _, _ := opened(t)
	for _, origin := range []string{"", httpOrigin + "/", httpOrigin + "?", httpOrigin + "#x", "ftp://127.0.0.1", "http://user@127.0.0.1"} {
		if _, e := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, origin, func(*http.Request) (fb.Access, error) { return access("owner", "epoch", "session"), nil }); e == nil {
			t.Fatalf("accepted origin %q", origin)
		}
	}
	if _, e := fb.NewHandler(nil, httpOrigin, func(*http.Request) (fb.Access, error) { return nil, nil }); e == nil {
		t.Fatal("nil store resolver")
	}
	if _, e := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, nil); e == nil {
		t.Fatal("nil provider")
	}
	calls := 0
	h, e := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) {
		calls++
		if calls == 1 {
			return access("owner", "epoch", "session"), nil
		}
		return nil, errors.New("secret internal path")
	})
	if e != nil {
		t.Fatal(e)
	}
	httpCall(t, h, "GET", "/api/files", "", 200, &fb.Snapshot{})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httpRequest("GET", "/api/files", ""))
	assertHTTPError(t, w, 403, "files_forbidden")
	for _, err := range []error{nil, &fb.Error{Code: "files_storage_uncertain"}, errors.New("secret path")} {
		h, e := fb.NewHandler(func() (*fb.Store, error) { return nil, err }, httpOrigin, func(*http.Request) (fb.Access, error) { return access("owner", "epoch", "session"), nil })
		if e != nil {
			t.Fatal(e)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httpRequest("GET", "/api/files", ""))
		code, status := "files_conflict", 409
		if err != nil {
			code, status = fb.ErrorCode(err), 503
		}
		assertHTTPError(t, w, status, code)
	}
}

func httpServer(t *testing.T, s *fb.Store, provider fb.AccessProvider, wrap ...func(http.Handler) http.Handler) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	origin := "http://" + ts.Listener.Addr().String()
	if provider == nil {
		provider = func(r *http.Request) (fb.Access, error) {
			session := r.Header.Get("X-Test-Session")
			if session == "" {
				session = "session"
			}
			return access("owner", "epoch", session), nil
		}
	}
	h, e := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, origin, provider)
	if e != nil {
		ts.Close()
		t.Fatal(e)
	}
	for _, decorate := range wrap {
		h = decorate(h)
	}
	ts.Config.Handler = h
	ts.Config.ReadTimeout = 10 * time.Second
	ts.Config.WriteTimeout = 15 * time.Second
	ts.Config.ReadHeaderTimeout = 5 * time.Second
	ts.Config.MaxHeaderBytes = 16 << 10
	ts.Start()
	t.Cleanup(ts.Close)
	return ts
}
func socketRequest(t *testing.T, ts *httptest.Server, path string, body io.Reader, media, session, stage string) *http.Response {
	t.Helper()
	r, e := http.NewRequest("POST", ts.URL+path, body)
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", ts.URL)
	r.Header.Set("Content-Type", media)
	if session != "" {
		r.Header.Set("X-Test-Session", session)
	}
	if stage != "" {
		r.Header.Set("X-Happy-File-Stage", stage)
	}
	response, e := ts.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	return response
}
func socketJSON(t *testing.T, ts *httptest.Server, path string, v any, status int, out any) {
	t.Helper()
	res := socketRequest(t, ts, path, strings.NewReader(httpJSON(v)), "application/json", "", "")
	defer res.Body.Close()
	raw, e := io.ReadAll(res.Body)
	if e != nil || res.StatusCode != status {
		t.Fatalf("%s response %d %q %v, want %d", path, res.StatusCode, raw, e, status)
	}
	if out != nil && fb.DecodeExact(raw, out) != nil {
		t.Fatalf("invalid %s DTO %q", path, raw)
	}
}
func TestHTTPStreamsOriginalBytes(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  []byte
	}{{"empty", []byte{}}, {"你好 café.dat", []byte{0, 255, 128, 1}}, {"html", []byte("<html><script>alert(1)</script></html>")}, {"svg", []byte("<svg onload='x'>\x00</svg>")}, {"maximum", bytes.Repeat([]byte{0, 255, 3, 4}, 4194304)}} {
		t.Run(tt.name, func(t *testing.T) {
			s, f, _ := opened(t)
			downloadDone := make(chan struct{})
			ts := httpServer(t, s, nil, func(h http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/api/files/download" {
						defer close(downloadDone)
					}
					h.ServeHTTP(w, r)
				})
			})
			var stage fb.Stage
			socketJSON(t, ts, "/api/files/stages", fb.ReserveRequest{Name: tt.name, Bytes: int64(len(tt.raw))}, 201, &stage)
			res := socketRequest(t, ts, "/api/files/stages/body", bytes.NewReader(tt.raw), "application/octet-stream", "", stage.ID)
			raw, e := io.ReadAll(res.Body)
			res.Body.Close()
			if e != nil || res.StatusCode != 200 || fb.DecodeExact(raw, &stage) != nil || stage.Status != "ready" {
				t.Fatalf("upload %d %q %v", res.StatusCode, raw, e)
			}
			var plan fb.Plan
			socketJSON(t, ts, "/api/files/preview", fb.Mutation{Operation: "publish", Version: 0, StageID: stage.ID}, 200, &plan)
			var receipt fb.Receipt
			socketJSON(t, ts, "/api/files/execute", fb.ExecuteRequest{PlanID: plan.ID, Key: key(1)}, 200, &receipt)
			res = socketRequest(t, ts, "/api/files/download", strings.NewReader(httpJSON(fb.DownloadRequest{FileID: receipt.FileID, Revision: 1, SHA256: receipt.After.SHA256})), "application/json", "", "")
			raw, e = io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != 200 || e != nil || !bytes.Equal(raw, tt.raw) {
				t.Fatalf("download status=%d bytes=%d err=%v", res.StatusCode, len(raw), e)
			}
			for name, want := range map[string]string{"Content-Type": "application/octet-stream", "Content-Length": fmt.Sprint(len(tt.raw)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; sandbox"} {
				if res.Header.Get(name) != want {
					t.Fatalf("%s=%q want %q", name, res.Header.Get(name), want)
				}
			}
			disposition := res.Header.Get("Content-Disposition")
			prefix := `attachment; filename="download.bin"; filename*=UTF-8''`
			if !strings.HasPrefix(disposition, prefix) {
				t.Fatalf("attachment %q", disposition)
			}
			name, e := url.PathUnescape(strings.TrimPrefix(disposition, prefix))
			if e != nil || name != tt.name || strings.ContainsAny(disposition, "\r\n") {
				t.Fatalf("unsafe filename %q", disposition)
			}
			for _, name := range []string{"Content-Encoding", "Content-Range", "ETag", "Access-Control-Allow-Origin"} {
				if _, ok := res.Header[name]; ok {
					t.Fatalf("unexpected %s", name)
				}
			}
			// Receiving Content-Length bytes need not wait for owned cleanup.
			// Join the download handler before checking descriptor ownership.
			select {
			case <-downloadDone:
			case <-time.After(time.Second):
				t.Fatal("download handler did not finish")
			}
			if f.OpenReaders() != 0 {
				t.Fatalf("descriptor leaked: %d", f.OpenReaders())
			}
		})
	}
}
func TestHTTPUploadFramingAndCleanup(t *testing.T) {
	for _, tt := range []struct {
		name, raw string
		declared  int64
		length    int64
		trailer   bool
		status    int
		code      string
	}{{"length-mismatch", "abc", 3, 2, false, 413, "files_size"}, {"short-chunked", "ab", 3, -1, false, 413, "files_size"}, {"extra-chunked", "abcd", 3, -1, false, 413, "files_size"}, {"declared-trailer", "abc", 3, -1, true, 400, "files_invalid"}} {
		t.Run(tt.name, func(t *testing.T) {
			s, _, a := opened(t)
			st, e := s.Reserve(a, "fixture", tt.declared)
			if e != nil {
				t.Fatal(e)
			}
			ts := httpServer(t, s, nil)
			r, e := http.NewRequest("POST", ts.URL+"/api/files/stages/body", io.NopCloser(strings.NewReader(tt.raw)))
			if e != nil {
				t.Fatal(e)
			}
			r.ContentLength = tt.length
			r.Header.Set("Origin", ts.URL)
			r.Header.Set("Content-Type", "application/octet-stream")
			r.Header.Set("X-Happy-File-Stage", st.ID)
			if tt.name == "length-mismatch" {
				r.Body = io.NopCloser(strings.NewReader("ab"))
			}
			if tt.trailer {
				r.Trailer = http.Header{"X-Test": []string{"late"}}
			}
			res, e := ts.Client().Do(r)
			if e != nil {
				t.Fatal(e)
			}
			raw, e := io.ReadAll(res.Body)
			res.Body.Close()
			var got fb.ErrorResponse
			if e != nil || res.StatusCode != tt.status || fb.DecodeExact(raw, &got) != nil || got.Code != tt.code {
				t.Fatalf("got %d %q %v", res.StatusCode, raw, e)
			}
			snap, e := s.List(a)
			if e != nil {
				t.Fatal(e)
			}
			if (tt.name == "short-chunked" || tt.name == "extra-chunked") && len(snap.Stages) != 0 {
				t.Fatalf("failed upload reservation leaked: %+v", snap.Stages)
			}
		})
	}
}
func TestHTTPUnsupportedPayloadController(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "fixture", 3)
	if e != nil {
		t.Fatal(e)
	}
	h := httpHandler(t, s)
	r := httpRequest("POST", "/api/files/stages/body", "abc")
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("X-Happy-File-Stage", st.ID)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertHTTPError(t, w, 503, "files_storage_unavailable")
	after, e := s.ReadStage(a, st.ID)
	if e != nil || after.Status != "reserved" {
		t.Fatalf("unsupported controller consumed stage %+v %v", after, e)
	}
}
func TestHTTPPreparedDownloadBeforeHeaders(t *testing.T) {
	s, f, a := opened(t)
	receipt := publish(t, s, a, "owned.dat", []byte{0, 1, 255}, key(1))
	ts := httpServer(t, s, nil)
	barrier := f.Pause(ft.PointOpenBlob)
	t.Cleanup(barrier.Release)
	f.FailOnce(ft.PointVerifyBlob, errors.New("synthetic continuity failure"))
	r, e := http.NewRequest("POST", ts.URL+"/api/files/download", strings.NewReader(httpJSON(fb.DownloadRequest{FileID: receipt.FileID, Revision: 1, SHA256: receipt.After.SHA256})))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", ts.URL)
	r.Header.Set("Content-Type", "application/json")
	type result struct {
		response *http.Response
		err      error
	}
	done := make(chan result, 1)
	go func() { res, e := ts.Client().Do(r); done <- result{res, e} }()
	select {
	case <-barrier.Reached:
	case got := <-done:
		if got.response != nil {
			got.response.Body.Close()
		}
		t.Fatalf("response escaped before descriptor preparation: %+v", got)
	case <-time.After(time.Second):
		t.Fatal("descriptor not prepared")
	}
	select {
	case got := <-done:
		if got.response != nil {
			got.response.Body.Close()
		}
		t.Fatal("headers sent before checked descriptor")
	default:
	}
	res, e := ts.Client().Get(ts.URL + "/api/files")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal("descriptor I/O held control lock")
	}
	barrier.Release()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatal(got.err)
		}
		raw, _ := io.ReadAll(got.response.Body)
		got.response.Body.Close()
		if got.response.StatusCode != 503 || strings.Contains(got.response.Header.Get("Content-Type"), "octet-stream") {
			t.Fatalf("unchecked bytes: %d %q", got.response.StatusCode, raw)
		}
	case <-time.After(time.Second):
		t.Fatal("failed preparation stuck")
	}
	if f.OpenReaders() != 0 {
		t.Fatal("failed preparation leaked reader")
	}
}
func rawHTTP(t *testing.T, ts *httptest.Server, head string) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	if _, e = io.WriteString(c, head); e != nil {
		t.Fatal(e)
	}
	return c
}
func waitHTTPStage(t *testing.T, s *fb.Store, a fb.Access, id, status string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, e := s.ReadStage(a, id)
		if e == nil && st.Status == status {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("stage never became %s", status)
}
func TestHTTPTwoPayloadsKeepControlsAndCancellation(t *testing.T) {
	s, _, _ := opened(t)
	a := access("owner", "epoch", "A")
	b := access("owner", "epoch", "B")
	sa, e := s.Reserve(a, "A.dat", 2)
	if e != nil {
		t.Fatal(e)
	}
	sb, e := s.Reserve(b, "B.dat", 2)
	if e != nil {
		t.Fatal(e)
	}
	ts := httpServer(t, s, nil)
	conns := []net.Conn{}
	for _, v := range []struct {
		a       fb.Access
		stage   fb.Stage
		session string
	}{{a, sa, "A"}, {b, sb, "B"}} {
		head := fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nX-Test-Session: %s\r\nContent-Length: 2\r\n\r\nx", ts.Listener.Addr(), ts.URL, v.stage.ID, v.session)
		conns = append(conns, rawHTTP(t, ts, head))
		waitHTTPStage(t, s, v.a, v.stage.ID, "uploading")
	}
	res := socketRequest(t, ts, "/api/files/stages/body", strings.NewReader("xx"), "application/octet-stream", "A", sa.ID)
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 429 {
		t.Fatalf("third payload queued/admitted: %d %q", res.StatusCode, raw)
	}
	start := time.Now()
	res, e = ts.Client().Get(ts.URL + "/api/files")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 200 || time.Since(start) > time.Second {
		t.Fatal("two payloads starved separate controls")
	}
	socketJSON(t, ts, "/api/files/receipt", fb.PlanRequest{PlanID: "p-" + strings.Repeat("a", 32)}, 404, &fb.ErrorResponse{})
	for i, st := range []fb.Stage{sa, sb} {
		session := []string{"A", "B"}[i]
		start = time.Now()
		res = socketRequest(t, ts, "/api/files/stages/cancel", strings.NewReader(httpJSON(fb.StageRequest{StageID: st.ID})), "application/json", session, "")
		raw, _ = io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || time.Since(start) > time.Second {
			t.Fatalf("cancel did not interrupt blocked network read: %d %q after %s", res.StatusCode, raw, time.Since(start))
		}
		conns[i].Close()
	}
}
func TestHTTPEightControlSlotsSeparateFromPayload(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "zero", 0)
	if e != nil {
		t.Fatal(e)
	}
	admitted := make(chan struct{}, 16)
	ts := httpServer(t, s, func(*http.Request) (fb.Access, error) {
		admitted <- struct{}{}
		return access("owner", "epoch", "session"), nil
	})
	for i := 0; i < 8; i++ {
		rawHTTP(t, ts, fmt.Sprintf("POST /api/files/receipt HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n", ts.Listener.Addr(), ts.URL))
		select {
		case <-admitted:
		case <-time.After(time.Second):
			t.Fatal("control not admitted")
		}
	}
	res, e := ts.Client().Get(ts.URL + "/api/files")
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 429 {
		t.Fatalf("ninth control %d %q", res.StatusCode, raw)
	}
	res = socketRequest(t, ts, "/api/files/stages/body", strings.NewReader(""), "application/octet-stream", "", st.ID)
	raw, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("controls consumed payload slots: %d %q", res.StatusCode, raw)
	}
}

// An earlier payload deadline must not leak into the next request on this
// exact connection; conversely the server's 10/15s defaults are not an 8s body cap.
func TestHTTPControlDeadlineAfterKeepAlivePayload(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "zero", 0)
	if e != nil {
		t.Fatal(e)
	}
	ts := httpServer(t, s, nil)
	c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nContent-Length: 0\r\n\r\n", ts.Listener.Addr(), ts.URL, st.ID))
	_ = c.SetReadDeadline(time.Now().Add(12 * time.Second))
	reader := bufio.NewReader(c)
	res, e := http.ReadResponse(reader, nil)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("first payload %d %q", res.StatusCode, raw)
	}
	start := time.Now()
	_, e = fmt.Fprintf(c, "POST /api/files/receipt HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n", ts.Listener.Addr(), ts.URL)
	if e != nil {
		t.Fatal(e)
	}
	res, e = http.ReadResponse(reader, nil)
	if e == nil {
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}
	elapsed := time.Since(start)
	if elapsed < 7*time.Second || elapsed > 9500*time.Millisecond {
		t.Fatalf("control body bound %s, want 8s, response=%v err=%v", elapsed, res, e)
	}
	if ts.Config.ReadTimeout != 10*time.Second || ts.Config.WriteTimeout != 15*time.Second {
		t.Fatal("changed global server timeouts")
	}
}
func TestHTTPRevocationInterruptsBlockedDownload(t *testing.T) {
	s, f, a := opened(t)
	receipt := publish(t, s, a, "large.dat", bytes.Repeat([]byte{123}, 16<<20), key(1))
	grant := access("owner", "epoch", "session")
	ts := httpServer(t, s, func(*http.Request) (fb.Access, error) { return grant, nil })
	c, e := net.DialTimeout("tcp", ts.Listener.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	if e = c.(*net.TCPConn).SetReadBuffer(1024); e != nil {
		t.Fatal(e)
	}
	body := httpJSON(fb.DownloadRequest{FileID: receipt.FileID, Revision: 1, SHA256: receipt.After.SHA256})
	_, e = fmt.Fprintf(c, "POST /api/files/download HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", ts.Listener.Addr(), ts.URL, len(body), body)
	if e != nil {
		t.Fatal(e)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	res, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		t.Fatalf("download status %d", res.StatusCode)
	}
	if f.OpenReaders() != 1 {
		t.Fatalf("download not held: %d", f.OpenReaders())
	}
	start := time.Now()
	grant.Revoke()
	if time.Since(start) > 300*time.Millisecond {
		t.Fatal("revocation joined blocked socket")
	}
	deadline := time.Now().Add(time.Second)
	for f.OpenReaders() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f.OpenReaders() != 0 {
		t.Fatal("revocation failed to interrupt actual blocked write/release descriptor")
	}
	c.Close()
	res.Body.Close()
}

type httpDeadlineAccess struct {
	fb.Access
	ctx context.Context
}

func (a httpDeadlineAccess) Context() context.Context { return a.ctx }
func TestHTTPGrantDeadlineInterruptsBlockedUpload(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "short-grant", 2)
	if e != nil {
		t.Fatal(e)
	}
	var once sync.Once
	grantStarted := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ts := httpServer(t, s, func(*http.Request) (fb.Access, error) {
		once.Do(func() { close(grantStarted) })
		return httpDeadlineAccess{Access: access("owner", "epoch", "session"), ctx: ctx}, nil
	})
	c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nContent-Length: 2\r\n\r\nx", ts.Listener.Addr(), ts.URL, st.ID))
	<-grantStarted
	waitHTTPStage(t, s, a, st.ID, "uploading")
	cancel()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	res, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e == nil {
		res.Body.Close()
		if res.StatusCode == 200 {
			t.Fatal("cancelled upload succeeded")
		}
	} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatalf("grant cancellation did not interrupt body read: %v", e)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snap, e := s.List(a)
		if e == nil && len(snap.Stages) == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("cancelled upload not cleaned up")
}

func TestHTTPRejectsAbsoluteTargetAndLateTrailer(t *testing.T) {
	t.Run("absolute-target", func(t *testing.T) {
		s, _, _ := opened(t)
		ts := httpServer(t, s, nil)
		c := rawHTTP(t, ts, fmt.Sprintf("GET %s/api/files HTTP/1.1\r\nHost: %s\r\n\r\n", ts.URL, ts.Listener.Addr()))
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		res, e := http.ReadResponse(bufio.NewReader(c), nil)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != 400 {
			t.Fatalf("noncanonical target: %d %q", res.StatusCode, raw)
		}
	})
	t.Run("undeclared-trailer", func(t *testing.T) {
		s, _, a := opened(t)
		st, e := s.Reserve(a, "trailer.dat", 3)
		if e != nil {
			t.Fatal(e)
		}
		ts := httpServer(t, s, nil)
		c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Late: value\r\n\r\n", ts.Listener.Addr(), ts.URL, st.ID))
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		res, e := http.ReadResponse(bufio.NewReader(c), nil)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode == 200 {
			t.Fatalf("late trailer accepted: %q", raw)
		}
		snap, e := s.List(a)
		if e != nil || len(snap.Stages) != 0 {
			t.Fatalf("late trailer retained ready stage: %+v %v", snap.Stages, e)
		}
	})
}
func TestHTTPErrorWhitelistStatusAndNoDetails(t *testing.T) {
	for _, tt := range []struct {
		code   string
		status int
	}{{"files_invalid", 400}, {"files_forbidden", 403}, {"files_not_found", 404}, {"files_method", 405}, {"files_conflict", 409}, {"files_name_conflict", 409}, {"files_expired", 409}, {"files_size", 413}, {"files_media", 415}, {"files_range", 416}, {"files_capacity", 429}, {"files_busy", 429}, {"files_storage_unavailable", 503}, {"files_storage_uncertain", 503}, {"secret/private/path", 503}} {
		t.Run(tt.code, func(t *testing.T) {
			h, e := fb.NewHandler(func() (*fb.Store, error) { return nil, &fb.Error{Code: tt.code} }, httpOrigin, func(*http.Request) (fb.Access, error) { return access("owner", "epoch", "session"), nil })
			if e != nil {
				t.Fatal(e)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httpRequest("GET", "/api/files", ""))
			code := tt.code
			if strings.Contains(code, "/") {
				code = "files_storage_unavailable"
			}
			assertHTTPError(t, w, tt.status, code)
		})
	}
}
func TestHTTPUploadSingleAttemptAndChunkedSuccess(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "chunked.dat", 3)
	if e != nil {
		t.Fatal(e)
	}
	ts := httpServer(t, s, nil)
	res := socketRequest(t, ts, "/api/files/stages/body", io.NopCloser(strings.NewReader("abc")), "application/octet-stream", "", st.ID)
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("chunked: %d %q", res.StatusCode, raw)
	}
	res = socketRequest(t, ts, "/api/files/stages/body", strings.NewReader("abc"), "application/octet-stream", "", st.ID)
	raw, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 409 {
		t.Fatalf("second attempt: %d %q", res.StatusCode, raw)
	}
	after, e := s.ReadStage(a, st.ID)
	if e != nil || after.Status != "ready" {
		t.Fatalf("second attempt damaged stage: %+v %v", after, e)
	}
}
func TestHTTPPayloadAuthNeverExtendsDeadlines(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "auth", 3)
	if e != nil {
		t.Fatal(e)
	}
	called := false
	h, e := fb.NewHandler(func() (*fb.Store, error) { called = true; return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) { return nil, errors.New("not authorized") })
	if e != nil {
		t.Fatal(e)
	}
	w := &httpDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := httpRequest("POST", "/api/files/stages/body", "abc")
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("X-Happy-File-Stage", st.ID)
	start := time.Now()
	h.ServeHTTP(w, r)
	assertHTTPError(t, w.ResponseRecorder, 403, "files_forbidden")
	if called {
		t.Fatal("unauthorized request reached store")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, deadline := range w.deadlines {
		if deadline.Sub(start) > 8500*time.Millisecond {
			t.Fatalf("unauthorized request extended deadline: %s", deadline.Sub(start))
		}
	}
}

type httpDeadlineRecorder struct {
	*httptest.ResponseRecorder
	mu        sync.Mutex
	deadlines []time.Time
}

func (w *httpDeadlineRecorder) SetReadDeadline(d time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deadlines = append(w.deadlines, d)
	return nil
}
func (w *httpDeadlineRecorder) SetWriteDeadline(d time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deadlines = append(w.deadlines, d)
	return nil
}

func TestHTTPProgressExtendsOnlyAuthenticatedPayload(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "slow.dat", 5)
	if e != nil {
		t.Fatal(e)
	}
	ts := httpServer(t, s, nil)
	c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nContent-Length: 5\r\n\r\na", ts.Listener.Addr(), ts.URL, st.ID))
	waitHTTPStage(t, s, a, st.ID, "uploading")
	for _, b := range []byte("bcde") {
		time.Sleep(3 * time.Second)
		if _, e = c.Write([]byte{b}); e != nil {
			t.Fatal(e)
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	res, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || fb.DecodeExact(raw, &st) != nil || st.Status != "ready" {
		t.Fatalf("progress beyond server 10s read timeout failed: %d %q %v", res.StatusCode, raw, e)
	}
}
func TestHTTPPayloadIdleExpiresWithoutProgress(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "idle.dat", 2)
	if e != nil {
		t.Fatal(e)
	}
	ts := httpServer(t, s, nil)
	start := time.Now()
	c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nContent-Length: 2\r\n\r\na", ts.Listener.Addr(), ts.URL, st.ID))
	waitHTTPStage(t, s, a, st.ID, "uploading")
	_ = c.SetReadDeadline(start.Add(12 * time.Second))
	res, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e == nil {
		res.Body.Close()
		if res.StatusCode == 200 {
			t.Fatal("idle upload succeeded")
		}
	}
	elapsed := time.Since(start)
	if elapsed < 9*time.Second || elapsed > 11500*time.Millisecond {
		t.Fatalf("idle expiration %s %v", elapsed, e)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snap, e := s.List(a)
		if e == nil && len(snap.Stages) == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("idle upload leaked reservation")
}
func TestHTTPPayloadBoundIncludesGrantDeadline(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "deadline.dat", 4)
	if e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(350 * time.Millisecond)
	grantCtx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	requestDeadlineCh := make(chan time.Time, 1)
	ts := httpServer(t, s, func(r *http.Request) (fb.Access, error) {
		d, _ := r.Context().Deadline()
		requestDeadlineCh <- d
		return httpDeadlineAccess{Access: access("owner", "epoch", "session"), ctx: grantCtx}, nil
	})
	c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nContent-Length: 4\r\n\r\na", ts.Listener.Addr(), ts.URL, st.ID))
	waitHTTPStage(t, s, a, st.ID, "uploading")
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	res, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e == nil {
		res.Body.Close()
		if res.StatusCode == 200 {
			t.Fatal("expired grant upload succeeded")
		}
	} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatalf("grant deadline did not break read: %v", e)
	}
	if time.Now().Before(deadline) || time.Since(deadline) > time.Second {
		t.Fatal("grant deadline not respected")
	}
	// The live request context exposes a fixed total bound, independent of
	// progress and the shorter session deadline subsequently imposed by Access.
	requestDeadline := <-requestDeadlineCh
	if remaining := time.Until(requestDeadline); remaining < 118*time.Second || remaining > 120*time.Second {
		t.Fatalf("total payload bound %s", remaining)
	}
}

func TestHTTPProgressExtendsActualWriteDeadline(t *testing.T) {
	s, f, a := opened(t)
	payload := bytes.Repeat([]byte{0, 255, 1, 2}, 5*32768/4)
	receipt := publish(t, s, a, "paced.dat", payload, key(1))
	ts := httptest.NewUnstartedServer(nil)
	origin := "http://" + ts.Listener.Addr().String()
	h, e := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, origin, func(*http.Request) (fb.Access, error) { return access("owner", "epoch", "session"), nil })
	if e != nil {
		t.Fatal(e)
	}
	handlerDone := make(chan struct{})
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		h.ServeHTTP(w, r)
	})
	ts.Config.ReadTimeout = 10 * time.Second
	ts.Config.WriteTimeout = 15 * time.Second
	ts.Config.ReadHeaderTimeout = 5 * time.Second
	ts.Config.MaxHeaderBytes = 16 << 10
	ts.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetWriteBuffer(1024)
		}
		return ctx
	}
	ts.Start()
	t.Cleanup(ts.Close)
	c, e := dialPacedDownloadSocket(ts.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	body := httpJSON(fb.DownloadRequest{FileID: receipt.FileID, Revision: 1, SHA256: receipt.After.SHA256})
	_, e = fmt.Fprintf(c, "POST /api/files/download HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", ts.Listener.Addr(), ts.URL, len(body), body)
	if e != nil {
		t.Fatal(e)
	}
	requestDeadline := time.Now().Add(28 * time.Second)
	_ = c.SetReadDeadline(requestDeadline)
	res, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("download %d", res.StatusCode)
	}
	got := make([]byte, len(payload))
	start := time.Now()
	for offset := 0; offset < len(got); offset += 32768 {
		time.Sleep(4 * time.Second)
		// Before reading the fourth block, the Linux writer must still be
		// active beyond the server's original 15-second deadline, rather than
		// having queued the entire file early for a slowly reading client.
		if runtime.GOOS == "linux" && offset == 3*32768 {
			if time.Since(start) <= ts.Config.WriteTimeout {
				t.Fatal("did not test beyond original deadline")
			}
			select {
			case <-handlerDone:
				t.Fatal("download already finished before final slow read")
			default:
			}
		}
		if _, e = io.ReadFull(res.Body, got[offset:offset+32768]); e != nil {
			t.Fatalf("progressing download interrupted at %d after %s: %v", offset, time.Since(start), e)
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("slow socket changed original bytes")
	}
	if _, e = res.Body.Read(make([]byte, 1)); e != io.EOF {
		t.Fatalf("final frame %v", e)
	}
	readers, err := httpDownloadReadersAfterHandler(handlerDone, requestDeadline, f)
	if err != nil {
		t.Fatal(err)
	}
	if readers != 0 {
		t.Fatal("slow download leaked descriptor")
	}
}

// Refusal must happen before reading any download request body when middleware
// hides deadline support; a timer plus Body.Close cannot unblock every reader.
func TestHTTPUnsupportedDownloadRefusesBeforeBody(t *testing.T) {
	s, _, _ := opened(t)
	h := httpHandler(t, s)
	read := false
	r := httpRequest("POST", "/api/files/download", "")
	r.ContentLength = -1
	r.Body = io.NopCloser(httpReadFunc(func([]byte) (int, error) { read = true; return 0, io.EOF }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertHTTPError(t, w, 503, "files_storage_unavailable")
	if read {
		t.Fatal("unsupported transfer consumed request body")
	}
}

type httpReadFunc func([]byte) (int, error)

func (f httpReadFunc) Read(p []byte) (int, error) { return f(p) }

type httpFailFlush struct{ httpDeadlineRecorder }

func (w *httpFailFlush) FlushError() error { return io.ErrClosedPipe }
func TestHTTPUploadFinalTailFailureAbortsTransport(t *testing.T) {
	s, _, a := opened(t)
	st, e := s.Reserve(a, "tail.dat", 3)
	if e != nil {
		t.Fatal(e)
	}
	h := httpHandler(t, s)
	r := httpRequest("POST", "/api/files/stages/body", "abc")
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("X-Happy-File-Stage", st.ID)
	w := &httpFailFlush{httpDeadlineRecorder: httpDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}}
	var aborted any
	func() { defer func() { aborted = recover() }(); h.ServeHTTP(w, r) }()
	if aborted != http.ErrAbortHandler {
		t.Fatalf("final response-tail error was ignored: %v", aborted)
	}
	// Transport failure is not rollback. Query the retained original stage,
	// never repeat the upload or manufacture a false deleted/not-applied result.
	after, e := s.ReadStage(a, st.ID)
	if e != nil || after.Status != "ready" {
		t.Fatalf("original ready stage lost: %+v %v", after, e)
	}
}
func TestHTTPMalformedBodiesCannotReachWrongOperation(t *testing.T) {
	s, _, _ := opened(t)
	h := httpHandler(t, s)
	for _, tt := range []struct{ path, body string }{{"/stages/read", `{"planId":"p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`}, {"/stages/cancel", `{"stageId":"s-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","key":"k-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`}, {"/preview", `{"operation":"publish","stageId":"s-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`}, {"/preview", `{"operation":"trash","version":0,"fileId":"f-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":1,"stageId":"s-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`}, {"/execute", `{"planId":"p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","key":"k-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirm":true}`}, {"/receipt", `{"planId":"p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","key":"k-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`}, {"/cancel", `{"PlanId":"p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`}} {
		t.Run(tt.path+tt.body, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httpRequest("POST", "/api/files"+tt.path, tt.body))
			assertHTTPError(t, w, 400, "files_invalid")
		})
	}
}
func TestHTTPBoundedUnknownLengthJSONAndCanonicalHeaders(t *testing.T) {
	s, _, _ := opened(t)
	h := httpHandler(t, s)
	r := httpRequest("POST", "/api/files/stages", strings.Repeat(" ", 4097))
	r.ContentLength = -1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertHTTPError(t, w, 413, "files_size")
	for _, modify := range []func(*http.Request){func(r *http.Request) { r.Host = "evil.invalid" }, func(r *http.Request) { r.Header.Del("Origin") }, func(r *http.Request) { r.Header.Add("Origin", httpOrigin) }, func(r *http.Request) { r.Header.Set("Origin", httpOrigin+"/") }} {
		r := httpRequest("POST", "/api/files/stages", `{"name":"fixture","bytes":0}`)
		modify(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		assertHTTPError(t, w, 403, "files_forbidden")
	}
	r = httpRequest("POST", "/api/files/stages", `{"name":"fixture","bytes":0}`)
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var st fb.Stage
	if w.Code != 201 || fb.DecodeExact(w.Body.Bytes(), &st) != nil {
		t.Fatalf("valid UTF8 media refused: %d %q", w.Code, w.Body)
	}
}

type httpRevokeOnCloseStorage struct {
	*ft.Storage
	revoke func()
}

func (s *httpRevokeOnCloseStorage) CreateBlob(id fb.BlobID) (fb.BlobWriter, error) {
	w, e := s.Storage.CreateBlob(id)
	if e != nil {
		return nil, e
	}
	return &httpRevokeBlobWriter{BlobWriter: w, revoke: s.revoke}, nil
}

type httpRevokeBlobWriter struct {
	fb.BlobWriter
	once   sync.Once
	revoke func()
}

func (w *httpRevokeBlobWriter) Close() error {
	e := w.BlobWriter.Close()
	w.once.Do(w.revoke)
	return e
}
func TestHTTPLateStoreCancellationRetirementStress(t *testing.T) {
	// Revoke at the seal/check boundary and observe deadlines after handler
	// retirement under two runtime Ps. Scheduling is not controlled: this bounded
	// stress observation does not prove callback completion or subsequent-request
	// safety on a reused connection.
	previous := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(previous)
	grant := access("owner", "epoch", "session")
	storage := &httpRevokeOnCloseStorage{Storage: ft.NewStorage(image(initial(t)), nil), revoke: grant.Revoke}
	s, e := fb.Open(storage, testStoreID)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	a := access("owner", "epoch", "session")
	st, e := s.Reserve(a, "queued-close", 3)
	if e != nil {
		t.Fatal(e)
	}
	h, e := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) { return grant, nil })
	if e != nil {
		t.Fatal(e)
	}
	r := httpRequest("POST", "/api/files/stages/body", "abc")
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("X-Happy-File-Stage", st.ID)
	w := &httpDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, r)
	if w.Code == 200 {
		t.Fatal("revoked seal succeeded")
	}
	w.mu.Lock()
	completed := len(w.deadlines)
	w.mu.Unlock()
	for i := 0; i < 5; i++ {
		runtime.Gosched()
	}
	time.Sleep(10 * time.Millisecond)
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.deadlines) != completed {
		t.Fatalf("retired handler changed socket deadlines: %d -> %d", completed, len(w.deadlines))
	}
}

// These requests intentionally withhold their final body byte. An early
// refusal must reach the client without net/http trying to drain that byte
// first, and must not leave the connection eligible for another request.
func TestHTTPEarlyRefusalDoesNotWaitForRemainingBody(t *testing.T) {
	t.Run("third-payload", func(t *testing.T) {
		s, _, _ := opened(t)
		ts := httpServer(t, s, nil)
		var first fb.Stage
		for _, session := range []string{"A", "B"} {
			a := access("owner", "epoch", session)
			st, e := s.Reserve(a, session+".dat", 2)
			if e != nil {
				t.Fatal(e)
			}
			if first.ID == "" {
				first = st
			}
			rawHTTP(t, ts, fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nX-Test-Session: %s\r\nContent-Length: 2\r\n\r\nx", ts.Listener.Addr(), ts.URL, st.ID, session))
			waitHTTPStage(t, s, a, st.ID, "uploading")
		}
		c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/stages/body HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/octet-stream\r\nX-Happy-File-Stage: %s\r\nX-Test-Session: A\r\nContent-Length: 2\r\n\r\nx", ts.Listener.Addr(), ts.URL, first.ID))
		assertHTTPPromptRefusal(t, c, 429, "files_busy")
	})
	t.Run("ninth-control", func(t *testing.T) {
		s, _, _ := opened(t)
		admitted := make(chan struct{}, 16)
		ts := httpServer(t, s, func(*http.Request) (fb.Access, error) {
			admitted <- struct{}{}
			return access("owner", "epoch", "session"), nil
		})
		for i := 0; i < 8; i++ {
			rawHTTP(t, ts, fmt.Sprintf("POST /api/files/receipt HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", ts.Listener.Addr(), ts.URL))
			select {
			case <-admitted:
			case <-time.After(time.Second):
				t.Fatal("control not admitted")
			}
		}
		c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/receipt HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", ts.Listener.Addr(), ts.URL))
		assertHTTPPromptRefusal(t, c, 429, "files_busy")
		select {
		case <-admitted:
			t.Fatal("ninth control reached authorization")
		default:
		}
	})
	t.Run("unsupported-middleware", func(t *testing.T) {
		s, _, _ := opened(t)
		ts := httpServer(t, s, nil, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// This real socket wrapper intentionally exposes neither Unwrap nor
				// deadline/flush methods. The handler must refuse payload admission.
				next.ServeHTTP(struct{ http.ResponseWriter }{w}, r)
			})
		})
		c := rawHTTP(t, ts, fmt.Sprintf("POST /api/files/download HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", ts.Listener.Addr(), ts.URL))
		assertHTTPPromptRefusal(t, c, 503, "files_storage_unavailable")
	})
}
func assertHTTPPromptRefusal(t *testing.T, c net.Conn, status int, code string) {
	t.Helper()
	start := time.Now()
	if e := c.SetReadDeadline(start.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	res, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatalf("refusal waited for the withheld body after %s: %v", time.Since(start), e)
	}
	defer res.Body.Close()
	raw, e := io.ReadAll(res.Body)
	var problem fb.ErrorResponse
	if e != nil || res.StatusCode != status || fb.DecodeExact(raw, &problem) != nil || problem.Code != code {
		t.Fatalf("refusal %d %q %v, want %d %s", res.StatusCode, raw, e, status, code)
	}
	if !res.Close {
		t.Fatal("refusal left the incomplete-body connection reusable")
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("refusal exceeded one second: %s", elapsed)
	}
	t.Logf("received %d %s with connection close in %s; remainder was never sent", status, code, time.Since(start))
}

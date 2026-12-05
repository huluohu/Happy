//go:build happy_m25_native_proof

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

func TestM25HTTPNativeMovePreviewExecute(t *testing.T) {
	t.Run("same root committed", func(t *testing.T) { runSameRootMoveMux(t, false, false) })
	t.Run("same root uncertain", func(t *testing.T) { runSameRootMoveMux(t, true, false) })
}
func TestM25OwnedLoopbackPrivateNativeMove(t *testing.T) { runSameRootMoveMux(t, false, true) }

func TestM25NodeModelPrivateNativeMove(t *testing.T) {
	runSameRootMoveMuxWithNode(t, false, true, true)
}

func TestM25MountedModelPrivateNativeMove(t *testing.T) {
	runSameRootMoveMuxWithNode(t, false, true, true)
}

type movedLoopbackBody struct {
	io.ReadCloser
	counter *atomic.Int64
}

func (b movedLoopbackBody) Read(p []byte) (int, error) { b.counter.Add(1); return b.ReadCloser.Read(p) }
func runSameRootMoveMux(t *testing.T, fault, transport bool) {
	runSameRootMoveMuxWithNode(t, fault, transport, false)
}
func runSameRootMoveMuxWithNode(t *testing.T, fault, transport, useNode bool) {
	dir := os.Getenv("HAPPY_M25_HTTP_JOIN_FIXTURE")
	if dir == "" {
		t.Fatal("owned fixture required")
	}
	raw, e := os.ReadFile(filepath.Join(dir, "independent-proof.json"))
	if e != nil {
		t.Fatal(e)
	}
	var proof core.MovedHTTPProofAnchor
	if json.Unmarshal(raw, &proof) != nil {
		t.Fatal("invalid provenance")
	}
	reference, e := core.OpenMovedHTTPReadProof(t.Context(), filepath.Join(dir, "native"), proof)
	if e != nil {
		t.Fatal(e)
	}
	defer reference.Close()
	subject := "mutable"
	if fault {
		subject = "mutable-fault"
	}
	target := filepath.Join(dir, subject)
	writer, e := core.OpenMovedHTTPWriteProof(t.Context(), reference, target, proof.Publication)
	if e != nil {
		t.Fatal(e)
	}
	defer writer.Close()
	address := "127.0.0.1:46031"
	var listener net.Listener
	if transport {
		listener, e = net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatalf("owned managed numeric loopback unavailable; no alternate transport: %v", e)
		}
		address = listener.Addr().String()
	}
	s := New(reference.OwnerGateway(), "", address, nil)
	mux := s.newPrivateSameRootFolderMux(writer)
	var bodyReads atomic.Int64
	var client *http.Client
	if transport {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" && (r.URL.Path == "/api/auth/mode" || r.URL.Path == "/api/state") || r.Method == "POST" && r.URL.Path == "/api/login" {
				s.ServeHTTP(w, r)
				return
			}
			r.Body = movedLoopbackBody{r.Body, &bodyReads}
			mux.ServeHTTP(w, r)
		})
		httpServer := &http.Server{Handler: h, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
		go httpServer.Serve(listener)
		t.Cleanup(func() { httpServer.Close() })
		network := &http.Transport{DialContext: func(ctx context.Context, network, dst string) (net.Conn, error) {
			if network != "tcp" || dst != address {
				return nil, io.ErrClosedPipe
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", address)
		}}
		defer network.CloseIdleConnections()
		client = &http.Client{Timeout: 7 * time.Second, Transport: network, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	send := func(w *httptest.ResponseRecorder, r *http.Request, handler http.Handler) {
		t.Helper()
		if !transport {
			handler.ServeHTTP(w, r)
			return
		}
		r.RequestURI = ""
		res, e := client.Do(r)
		if e != nil {
			t.Fatal("real numeric-loopback request failed", e)
		}
		defer res.Body.Close()
		body, e := io.ReadAll(io.LimitReader(res.Body, 65537))
		if e != nil || len(body) > 65536 {
			t.Fatal("invalid bounded loopback response", e)
		}
		for k, values := range res.Header {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(res.StatusCode)
		w.Write(body)
	}
	login := func() (*http.Cookie, string) {
		r := httptest.NewRequest("GET", s.origin+"/api/auth/mode", nil)
		w := httptest.NewRecorder()
		send(w, r, s)
		c := w.Result().Cookies()
		if len(c) == 0 {
			t.Fatal("no native login intent")
		}
		r = httptest.NewRequest("POST", s.origin+"/api/login", strings.NewReader(`{"username":"fixture-owner","password":"synthetic persistent identity fixture"}`))
		r.AddCookie(c[0])
		r.Header.Set("Origin", s.origin)
		r.Header.Set("Content-Type", "application/json")
		w = httptest.NewRecorder()
		send(w, r, s)
		cs := w.Result().Cookies()
		if w.Code != 200 || len(cs) == 0 {
			t.Fatal("owner login", w.Code)
		}
		r = httptest.NewRequest("GET", s.origin+"/api/state", nil)
		r.AddCookie(cs[0])
		w = httptest.NewRecorder()
		send(w, r, s)
		var state struct{ SessionStamp string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &state) != nil || state.SessionStamp == "" {
			t.Fatal("tracked owner stamp", w.Code)
		}
		return cs[0], state.SessionStamp
	}
	c, stamp := login()
	different, differentStamp := login()
	r := proof.Move.Plan.Request
	q := movedHTTPPreviewRequest{string(r.Folder), string(r.From), string(r.To), r.FolderRev, r.FromRev, r.ToRev, r.Generation}
	raw, _ = json.Marshal(q)
	call := func(path, ver string, c *http.Cookie, stamp string, body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", s.origin+path, body)
		if c != nil {
			r.AddCookie(c)
		}
		r.Header.Set("Origin", s.origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Happy-Session", stamp)
		r.Header.Set(privateFolderProtocolHeader, ver)
		w := httptest.NewRecorder()
		send(w, r, mux)
		return w
	}
	browse := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", s.origin+privateFolderNavigationPath+"?parent="+q.Folder, nil)
		req.AddCookie(c)
		req.Header.Set("X-Happy-Session", stamp)
		req.Header.Set(privateFolderProtocolHeader, "3")
		w := httptest.NewRecorder()
		send(w, req, mux)
		return w
	}
	if w := browse(); w.Code != 503 || strings.Contains(w.Body.String(), "publish.txt") {
		t.Fatal("existing independent reference provided fallback before same-root commit", w.Code)
	}
	if w := call("/api/state", "3", c, stamp, bytes.NewReader(raw)); w.Code != 404 {
		t.Fatal("private handler widened route scope", w.Code)
	}
	spy := new(privateFolderTestNeverRead)
	var testBody io.Reader = spy
	if transport {
		testBody = strings.NewReader(`{"ordinary":"old client"}`)
	}
	if w := call(movedHTTPPreviewPath, "2", c, stamp, testBody); w.Code != 409 || spy.calls != 0 || transport && bodyReads.Load() != 0 {
		t.Fatal("old request read body", w.Code)
	}
	index := filepath.Join(target, "private-files-v1", "index.json")
	before, _ := os.ReadFile(index)
	if useNode {
		node := os.Getenv("HAPPY_M25_NODE")
		if !filepath.IsAbs(node) {
			t.Fatal("pinned Node required")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		v := exec.CommandContext(ctx, node, "--version")
		v.Env = []string{}
		if ver, err := v.Output(); err != nil || string(ver) != "v24.22.2\n" {
			t.Fatal("unexpected Node version")
		}
		script := "m25node/run.mjs"
		if t.Name() == "TestM25MountedModelPrivateNativeMove" {
			script = os.Getenv("HAPPY_M25_MOUNTED_RUNNER")
			if !filepath.IsAbs(script) || filepath.Base(script) != "mounted.mjs" {
				t.Fatal("exact isolated mounted source required")
			}
		}
		cmd := exec.CommandContext(ctx, node, script)
		cmd.Env = []string{}
		in, _ := json.Marshal(map[string]any{"origin": s.origin, "proposal": q, "username": "fixture-owner", "password": "synthetic persistent identity fixture", "fileID": proof.Published.FileID})
		cmd.Stdin = bytes.NewReader(in)
		if out, err := cmd.Output(); err != nil || string(out) != "M25 NODE MODEL LOOPBACK OK\n" {
			if use := regexp.MustCompile(`^M25 MOUNTED CHECKPOINT [0-9]{1,2}
$`); use.Match(out) {
				t.Fatalf("Node workflow did not verify: %s", strings.TrimSpace(string(out)))
			}
			t.Fatal("Node model workflow did not verify")
		}
		req := httptest.NewRequest("GET", s.origin+"/api/state", nil)
		req.AddCookie(c)
		req.Header.Set("X-Happy-Session", stamp)
		owner, ok := s.filePrincipal(req)
		if !ok {
			t.Fatal("owner scope lost")
		}
		source, err := writer.List(t.Context(), owner, q.Source)
		if err != nil || len(source) != 0 {
			t.Fatal("source scope did not clear")
		}
		dest, err := writer.List(t.Context(), owner, q.Destination)
		if err != nil || len(dest) != 1 || dest[q.Folder] == "" {
			t.Fatal("destination missing exact folder")
		}
		after, err := os.ReadFile(index)
		if err != nil || bytes.Equal(before, after) {
			t.Fatal("no durable move observed")
		}
		return
	}
	wrong := q
	wrong.Generation++
	bad, _ := json.Marshal(wrong)
	if w := call(movedHTTPPreviewPath, "3", c, stamp, bytes.NewReader(bad)); w.Code != 409 {
		t.Fatal("stale generation not refused", w.Code)
	}
	w := call(movedHTTPPreviewPath, "3", c, stamp, bytes.NewReader(raw))
	var review movedHTTPReviewReply
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &review) != nil || review.movedHTTPPreviewRequest != q || review.Plan == "" || review.Digest == "" {
		t.Fatal("unverified exact move review", w.Code)
	}
	yes := movedHTTPConfirmation{review.Plan, review.Digest, true}
	no := yes
	no.Acknowledge = false
	refuse, _ := json.Marshal(no)
	accept, _ := json.Marshal(yes)
	if w := call(movedHTTPExecutePath, "3", c, stamp, bytes.NewReader(refuse)); w.Code != 400 {
		t.Fatal("no affirmative consent", w.Code)
	}
	if w := call(movedHTTPExecutePath, "3", different, differentStamp, bytes.NewReader(accept)); w.Code != 409 {
		t.Fatal("different real session moved", w.Code)
	}
	untouched, _ := os.ReadFile(index)
	if !bytes.Equal(untouched, before) {
		t.Fatal("review/refusal wrote media")
	}
	if fault {
		writer.InjectOwnedTerminalFault()
	}
	w = call(movedHTTPExecutePath, "3", c, stamp, bytes.NewReader(accept))
	if fault {
		pending, e := os.ReadFile(index)
		if e != nil || bytes.Equal(pending, before) || !bytes.Contains(pending, []byte(`"Status":"unknown"`)) ||
			w.Code != 503 || strings.Contains(w.Body.String(), "receiptId") {
			t.Fatal("actual native uncertainty returned a result", w.Code, e)
		}
		if q := browse(); q.Code != 503 || strings.Contains(q.Body.String(), "publish.txt") {
			t.Fatal("uncertain root fell back", q.Code)
		}
		if q := call(movedHTTPExecutePath, "3", c, stamp, bytes.NewReader(accept)); q.Code == 200 {
			t.Fatal("uncertain root continued writing")
		}
		if q := call(movedHTTPPreviewPath, "3", c, stamp, bytes.NewReader(raw)); q.Code == 200 {
			t.Fatal("uncertain root opened another plan")
		}
		kept, _ := os.ReadFile(index)
		if !bytes.Equal(kept, pending) {
			t.Fatal("uncertain evidence did not remain exact")
		}
		return
	}
	var result movedHTTPResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Receipt == "" || result.Status != "committed" || result.Generation != q.Generation+2 {
		t.Fatal("real selected native move failed", w.Code)
	}
	var observed privateFolderNavigationView
	browsed := browse()
	if browsed.Code != 200 || json.Unmarshal(browsed.Body.Bytes(), &observed) != nil || observed.Generation != result.Generation ||
		observed.Parent != q.Destination || observed.Folder.ID != q.Folder || len(observed.Files) != 1 || observed.Files[0].ID != proof.Published.FileID {
		t.Fatal("same mux failed fresh exact same-root read", browsed.Code)
	}
	after, _ := os.ReadFile(index)
	if bytes.Equal(before, after) {
		t.Fatal("synthetic move response")
	}
	if w := call(movedHTTPExecutePath, "3", c, stamp, bytes.NewReader(accept)); w.Code != 409 {
		t.Fatal("repeat allowed", w.Code)
	}
	req := httptest.NewRequest("GET", s.origin+"/api/state", nil)
	req.AddCookie(c)
	req.Header.Set("X-Happy-Session", stamp)
	owner, ok := s.filePrincipal(req)
	if !ok {
		t.Fatal("owner lost after move")
	}
	a, e := writer.List(t.Context(), owner, q.Source)
	if e != nil || len(a) != 0 {
		t.Fatal("source still shows folder", e)
	}
	b, e := writer.List(t.Context(), owner, q.Destination)
	if e != nil || b[q.Folder] == "" {
		t.Fatal("destination lacks moved folder", e)
	}
	exact, _ := os.ReadFile(index)
	if !bytes.Equal(exact, after) {
		t.Fatal("replay changed native bytes")
	}
}

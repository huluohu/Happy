package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func grpcRuntimeStatus(resp *http.Response) string {
	if v := resp.Trailer.Get("Grpc-Status"); v != "" {
		return v
	}
	return resp.Header.Get("Grpc-Status")
}
func grpcWait(t *testing.T, f func() bool) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !f() {
		select {
		case <-timer.C:
			t.Fatal("condition not reached")
		case <-tick.C:
		}
	}
}
func TestGRPCRuntimeEarlyFinalAndFaults(t *testing.T) {
	for _, mode := range []string{"zero", "header-body", "header-half", "bad-status", "truncated", "missing"} {
		t.Run(mode, func(t *testing.T) {
			target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("X-Initial", "value")
				switch mode {
				case "zero":
					w.Header().Set("Grpc-Status", "0")
				case "header-body":
					w.Header().Set("Grpc-Status", "0")
					w.Write(grpcRuntimeFrame("bad"))
				case "header-half":
					w.Header().Set("Grpc-Status", "0")
					w.Write([]byte{0})
				case "bad-status":
					w.Header().Set("Grpc-Status", "00")
				case "truncated":
					w.Header().Set("Trailer", "Grpc-Status")
					w.Write([]byte{0, 0, 0, 0, 3, 1})
					w.Header().Set("Grpc-Status", "0")
				case "missing":
					w.Write(grpcRuntimeFrame("ok"))
				}
			}))
			rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
			cc := grpcTestConn(t, rt.address())
			pr, pw := io.Pipe()
			defer pr.Close()
			defer pw.Close()
			resp := grpcTestRequest(t, cc, rt.address(), "/S/M", pr)
			b, e := io.ReadAll(resp.Body)
			if mode == "truncated" {
				if e == nil {
					t.Fatal("partial response not reset")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			want := "13"
			if mode == "zero" {
				want = "0"
				if resp.Trailer.Get("X-Initial") != "" {
					t.Error("initial metadata duplicated into terminal trailers")
				}
				if resp.Header.Get("X-Initial") != "value" {
					t.Error("initial metadata lost")
				}
			}
			if mode == "missing" {
				want = "2"
			}
			if got := grpcRuntimeStatus(resp); got != want {
				t.Fatalf("status %q want %q body=%x", got, want, b)
			}
			if mode == "header-body" || mode == "header-half" {
				if len(b) != 0 {
					t.Fatal("initial status body forwarded")
				}
			}
		})
	}
	for _, flow := range []bool{false, true} {
		for _, trailers := range []bool{false, true} {
			for _, status := range []string{"0", "7"} {
				t.Run(fmt.Sprintf("early/flow%v/trailers%v/%s", flow, trailers, status), func(t *testing.T) {
					entered := make(chan struct{})
					release := make(chan struct{})
					target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						close(entered)
						<-release
						w.Header().Set("Content-Type", "application/grpc")
						if trailers {
							w.Header().Set("Trailer", "Grpc-Status")
							w.Write(grpcRuntimeFrame("early"))
							http.NewResponseController(w).Flush()
							w.Header().Set("Grpc-Status", status)
						} else {
							w.Header().Set("Grpc-Status", status)
						}
					}))
					rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
					cc := grpcTestConn(t, rt.address())
					pr, pw := io.Pipe()
					defer pr.Close()
					defer pw.Close()
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					req, _ := http.NewRequestWithContext(ctx, "POST", "http://"+rt.address()+"/S/M", pr)
					req.Header.Set("Content-Type", "application/grpc")
					req.Header.Set("Te", "trailers")
					type result struct {
						r *http.Response
						e error
					}
					ch := make(chan result, 1)
					go func() { r, e := cc.RoundTrip(req); ch <- result{r, e} }()
					uploadDone := make(chan struct{})
					if flow {
						go func() { defer close(uploadDone); pw.Write(grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 4<<20)))) }()
					} else {
						close(uploadDone)
					}
					select {
					case <-entered:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					close(release)
					v := <-ch
					if v.e != nil {
						t.Fatal(v.e)
					}
					b, e := io.ReadAll(v.r.Body)
					v.r.Body.Close()
					if e != nil {
						t.Fatal(e)
					}
					if got := grpcRuntimeStatus(v.r); got != status {
						t.Fatalf("status=%s want=%s body=%x", got, status, b)
					}
					if trailers && !bytes.Equal(b, grpcRuntimeFrame("early")) {
						t.Fatal("payload lost")
					}
					if !trailers && len(b) != 0 {
						t.Fatal("unexpected body")
					}
					pw.Close()
					pr.Close()
					<-uploadDone
					grpcWait(t, func() bool { rt.mu.Lock(); defer rt.mu.Unlock(); return len(rt.calls) == 0 })
				})
			}
		}
	}
}
func TestGRPCRuntimeUploadFailureInterruptsUpstream(t *testing.T) {
	entered := make(chan struct{})
	gone := make(chan struct{})
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(gone) }))
	rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
	cc := grpcTestConn(t, rt.address())
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "POST", "http://"+rt.address()+"/S/M", pr)
	r.Header.Set("Content-Type", "application/grpc")
	r.Header.Set("Te", "trailers")
	type result struct {
		r *http.Response
		e error
	}
	ch := make(chan result, 1)
	go func() { resp, e := cc.RoundTrip(r); ch <- result{resp, e} }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	pw.Write([]byte{1, 0, 0, 0, 0})
	v := <-ch
	if v.e != nil {
		t.Fatal(v.e)
	}
	_, e := io.ReadAll(v.r.Body)
	v.r.Body.Close()
	if e != nil {
		t.Fatal(e)
	}
	if grpcRuntimeStatus(v.r) != "13" {
		t.Fatal("upload cause overwritten", grpcRuntimeStatus(v.r))
	}
	select {
	case <-gone:
	case <-ctx.Done():
		t.Fatal("upstream not interrupted")
	}
}
func TestGRPCRuntimeRequestRejection(t *testing.T) {
	var calls atomic.Int32
	target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	rt := grpcTestRuntime(t, grpcTestSpec(t, target, root))
	cc := grpcTestConn(t, rt.address())
	for _, mode := range []string{"path", "authority", "method", "connect", "compression", "trailer"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := http.NewRequest("POST", "http://"+rt.address()+"/S/M", nil)
			r.Header.Set("Content-Type", "application/grpc")
			r.Header.Set("Te", "trailers")
			switch mode {
			case "path":
				r.URL.Path = "/bad"
			case "authority":
				r.Host = "evil.local"
			case "method":
				r.Method = "GET"
			case "connect":
				r.Method = "CONNECT"
			case "compression":
				r.Header.Set("Grpc-Encoding", "br")
			case "trailer":
				r.Trailer = http.Header{"X-Late": nil}
				r.Body = io.NopCloser(bytes.NewReader(grpcRuntimeFrame("x")))
			}
			resp, e := cc.RoundTrip(r)
			if e != nil {
				t.Fatal(e)
			}
			io.ReadAll(resp.Body)
			resp.Body.Close()
			want := "13"
			if mode == "compression" {
				want = "12"
				if resp.Header.Get("Grpc-Accept-Encoding") != "identity,gzip" {
					t.Fatal("unsupported compression response must advertise the proxy's supported algorithms")
				}
			}
			if grpcRuntimeStatus(resp) != want {
				t.Fatal(grpcRuntimeStatus(resp))
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("rejected request dialed application")
	}
}

type grpcReadSignal struct {
	io.ReadCloser
	entered chan struct{}
	once    atomic.Bool
}

func (r *grpcReadSignal) Read(p []byte) (int, error) {
	n, e := r.ReadCloser.Read(p)
	if r.once.CompareAndSwap(false, true) {
		close(r.entered)
	}
	return n, e
}

type grpcControllerWriter struct{ http.ResponseWriter }

func (grpcControllerWriter) SetReadDeadline(time.Time) error { return nil }
func TestGRPCRuntimeOwnedPipeCleanup(t *testing.T) {
	source := &grpcReadSignal{ReadCloser: io.NopCloser(bytes.NewReader(grpcRuntimeFrame("payload"))), entered: make(chan struct{})}
	c := &grpcCall{source: source, rc: http.NewResponseController(grpcControllerWriter{}), upstreamCancel: func() {}}
	c.pr, c.pw = io.Pipe()
	done := make(chan struct{})
	r := &http.Request{}
	go c.upload(r, false, done)
	grpcAwait(t, source.entered)
	c.stopUpload()
	grpcAwait(t, done)
	c.mu.Lock()
	cause := c.cause
	c.mu.Unlock()
	if cause != 0 {
		t.Fatalf("owned pipe cleanup became semantic cause %d", cause)
	}
}

func TestGRPCRuntimeCanceledCandidateCannotCommit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := &grpcCall{ctx: ctx}
	cancel()
	final, aborted := c.result(grpcTerminal{Status: 0})
	if !aborted || final.Status == 0 {
		t.Fatalf("canceled context committed candidate status=%d aborted=%v", final.Status, aborted)
	}
}

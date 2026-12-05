package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var errGRPCUploadStopped = errors.New("grpc_upload_stopped")

// One handler is the sole response writer. The upload pump and cancellation
// callback only record causes and interrupt resources owned by this call.
type grpcCall struct {
	mu                       sync.Mutex
	ctx                      context.Context
	cancel                   context.CancelFunc
	upstreamCancel           context.CancelFunc
	cc                       *http.ClientConn
	rc                       *http.ResponseController
	pr                       *io.PipeReader
	pw                       *io.PipeWriter
	source                   io.ReadCloser
	cause                    uint8
	aborted, upstreamStopped bool
	finalized                bool
	readStopped              atomic.Bool
	sdkClosed                atomic.Bool
	pipeStopped              atomic.Bool
	stopOnce                 sync.Once
}

func (c *grpcCall) record(status uint8) {
	c.mu.Lock()
	if c.cause == 0 {
		c.cause = status
	}
	c.mu.Unlock()
}
func (c *grpcCall) stopUpstream() {
	c.mu.Lock()
	c.upstreamStopped = true
	cc := c.cc
	c.mu.Unlock()
	c.upstreamCancel()
	if cc != nil {
		cc.Close()
	}
}
func (c *grpcCall) register(cc *http.ClientConn) {
	c.mu.Lock()
	c.cc = cc
	stopped := c.upstreamStopped
	c.mu.Unlock()
	if stopped {
		cc.Close()
	}
}
func (c *grpcCall) stopUpload() {
	c.stopOnce.Do(func() {
		// Unlike a write deadline, the HTTP/2 read deadline only closes the
		// request body pipe. Its exported error identity provides cleanup provenance.
		c.readStopped.Store(true)
		c.rc.SetReadDeadline(time.Now().Add(-time.Second))
		c.pipeStopped.Store(true)
		c.pr.CloseWithError(errGRPCUploadStopped)
		// The pump exclusively closes the writer. Closing both ends here
		// would replace our reader-close sentinel with generic ErrClosedPipe.
	})
}
func (c *grpcCall) abort() {
	status := uint8(1)
	if errors.Is(c.ctx.Err(), context.DeadlineExceeded) {
		status = 4
	}
	c.mu.Lock()
	if c.finalized {
		c.mu.Unlock()
		return
	}
	c.aborted = true
	if c.cause == 0 {
		c.cause = status
	}
	c.mu.Unlock()
	c.rc.SetWriteDeadline(time.Now().Add(-time.Second))
	c.stopUpload()
	c.stopUpstream()
}
func (c *grpcCall) result(candidate grpcTerminal) (grpcTerminal, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ctx.Err(); err != nil {
		c.aborted = true
		if c.cause == 0 {
			c.cause = 1
			if errors.Is(err, context.DeadlineExceeded) {
				c.cause = 4
			}
		}
	}
	if c.cause != 0 {
		candidate = grpcTerminal{Status: c.cause}
	}
	return candidate, c.aborted
}

// Finalization follows the last actual frontend Flush. Checking ctx.Err here
// closes the window where cancellation is ready but AfterFunc has not started.
// A later external cancellation cannot retroactively revoke a committed result.
func (c *grpcCall) finishWrites() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.aborted || c.ctx.Err() != nil {
		return false
	}
	c.finalized = true
	return true
}

// Only an SDK-origin Close of the destination pipe permits ErrClosedPipe
// exclusion; Read/Envelope/Limit failures never use this marker.
type grpcSDKBody struct{ c *grpcCall }

func (b grpcSDKBody) Read(p []byte) (int, error) { return b.c.pr.Read(p) }
func (b grpcSDKBody) Close() error               { b.c.sdkClosed.Store(true); return b.c.pr.Close() }

type grpcUploadSource struct{ c *grpcCall }

func (s grpcUploadSource) Read(p []byte) (int, error) {
	n, e := s.c.source.Read(p)
	if n == 0 && s.c.readStopped.Load() && errors.Is(e, os.ErrDeadlineExceeded) {
		return n, errGRPCUploadStopped
	}
	return n, e
}
func (c *grpcCall) upload(r *http.Request, gzip bool, done chan<- struct{}) {
	defer close(done)
	_, e := grpcCopyEncodedMessages(c.pw, grpcUploadSource{c}, gzip)
	if e == nil && len(r.Trailer) != 0 {
		e = errGRPCProtocol
	}
	if e != nil {
		var ce *grpcCopyError
		cleanup := errors.As(e, &ce) && ((ce.Stage == grpcCopyRead && errors.Is(ce.Err, errGRPCUploadStopped)) || (ce.Stage == grpcCopyWrite && ((c.sdkClosed.Load() && errors.Is(ce.Err, io.ErrClosedPipe)) || (c.pipeStopped.Load() && errors.Is(ce.Err, errGRPCUploadStopped)))))
		if !cleanup {
			c.record(grpcErrorStatus(e))
			c.stopUpstream()
		}
	}
	c.pw.CloseWithError(e)
}
func grpcErrorStatus(e error) uint8 {
	if errors.Is(e, errGRPCUnsupportedEncoding) {
		return 12
	}
	if errors.Is(e, errGRPCLimit) {
		return 8
	}
	return 13
}

const grpcFrontendPseudoBytes = len(":status") + len("200") + 32

// These maps describe complete outbound blocks, not intermediate metadata.
// A present nil Date/Content-Length suppresses SDK synthesis, including when
// the first header block is flushed by handler return rather than by Write.
func grpcFrontendInitial(metadata http.Header) (http.Header, error) {
	h := make(http.Header)
	for k, vs := range metadata {
		if k != "Grpc-Status" && k != "Grpc-Message" {
			h[k] = append([]string(nil), vs...)
		}
	}
	h.Set("Content-Type", "application/grpc")
	h.Set("Trailer", "Grpc-Status, Grpc-Message")
	h["Content-Length"] = nil
	if _, present := h["Date"]; !present {
		h["Date"] = nil
	}
	return h, grpcHeaderSize(h, grpcFrontendPseudoBytes)
}
func grpcFrontendTrailers(final grpcTerminal) (http.Header, error) {
	h := make(http.Header)
	for k, vs := range final.Metadata {
		if k != "Content-Type" && k != "Grpc-Status" && k != "Grpc-Message" {
			h[k] = append([]string(nil), vs...)
		}
	}
	h.Set("Grpc-Status", strconv.Itoa(int(final.Status)))
	if final.Message != "" {
		h.Set("Grpc-Message", final.Message)
	}
	return h, grpcHeaderSize(h, 0)
}
func grpcReplaceHeaders(dst, src http.Header) {
	clear(dst)
	for k, vs := range src {
		dst[k] = vs
	}
}
func grpcSafeFinal(w http.ResponseWriter, status uint8) {
	grpcWriteFinal(w, status, status == 12)
}
func grpcWriteFinal(w http.ResponseWriter, status uint8, announceEncoding bool) {
	h := http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {strconv.Itoa(int(status))}, "Date": nil, "Content-Length": nil}
	if announceEncoding {
		// Local unsupported encoding reply only; an unconfigured service
		// also returns UNIMPLEMENTED but does not negotiate encodings.
		h.Set("Grpc-Accept-Encoding", "identity,gzip")
	}
	if grpcHeaderSize(h, grpcFrontendPseudoBytes) != nil {
		return
	} // Fixed, bounded error fields only.
	grpcReplaceHeaders(w.Header(), h)
	w.WriteHeader(200)
}

type grpcFlushWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (f grpcFlushWriter) Write(p []byte) (int, error) {
	n, e := f.w.Write(p)
	if e == nil {
		e = f.rc.Flush()
	}
	return n, e
}
func (rt *grpcRuntime) serveHTTP(w http.ResponseWriter, r *http.Request) {
	rt.mu.Lock()
	if rt.closed {
		rt.mu.Unlock()
		return
	}
	rt.wg.Add(1) // Includes rejected/pre-admission handlers, not just RPCs.
	rt.mu.Unlock()
	defer rt.wg.Done()
	admitted := time.Now()
	in, e := grpcValidateRequest(r, rt.spec, admitted)
	if e != nil {
		grpcSafeFinal(w, grpcErrorStatus(e))
		return
	}
	service, _, _ := strings.Cut(in.Path[1:], "/")
	upstream, allowed := rt.upstream(service)
	if !allowed {
		grpcWriteFinal(w, 12, false)
		return
	}
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Time{}) != nil || rc.SetWriteDeadline(time.Time{}) != nil {
		grpcSafeFinal(w, 13)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Deadline)
	upctx, upcancel := context.WithCancel(ctx)
	c := &grpcCall{ctx: ctx, cancel: cancel, upstreamCancel: upcancel, rc: rc, source: r.Body}
	c.pr, c.pw = io.Pipe()
	if !rt.beginCall(c) {
		cancel()
		upcancel()
		c.pr.Close()
		c.pw.Close()
		grpcSafeFinal(w, 8)
		return
	}
	defer rt.endCall(c)
	callbackDone := make(chan struct{})
	stopCallback := context.AfterFunc(ctx, func() { defer close(callbackDone); c.abort() })
	pumpDone := make(chan struct{})
	go c.upload(r, in.Header.Get("Grpc-Encoding") == "gzip", pumpDone)
	// All callbacks are stopped/joined before ResponseWriter is returned to SDK.
	// Upstream cleanup uses a different context and cannot trigger frontend abort.
	defer func() {
		c.stopUpload()
		<-pumpDone
		if !stopCallback() {
			<-callbackDone
		}
		c.source.Close()
		c.stopUpstream()
		cancel()
	}()
	candidate := grpcTerminal{Status: 14}
	var stats grpcCopyStats
	partial := false
	sent := false
	var initial http.Header
	sendHeaders := func(metadata http.Header) error {
		h, err := grpcFrontendInitial(metadata)
		if err != nil {
			return err
		}
		grpcReplaceHeaders(w.Header(), h)
		w.WriteHeader(200)
		sent = true
		return nil
	}
	run := func() {
		dctx, dcancel := context.WithTimeout(upctx, 5*time.Second)
		cc, err := upstream.transport.NewClientConn(dctx, "https", upstream.target)
		dcancel()
		if err != nil {
			return
		}
		c.register(cc)
		timeout, err := grpcRemainingTimeout(in.Deadline, time.Now())
		if err != nil {
			c.record(4)
			return
		}
		_, port, _ := net.SplitHostPort(upstream.target)
		authority := net.JoinHostPort(upstream.serverName, port)
		out := &http.Request{Method: "POST", URL: &url.URL{Scheme: "https", Host: authority, Path: in.Path}, Host: authority, Header: in.Header, Body: grpcSDKBody{c}, ContentLength: -1}
		out = out.WithContext(upctx)
		out.Header.Set("Grpc-Timeout", timeout)
		// The SDK otherwise inserts this field after our budget check. Keep the
		// previous default wire value explicit so the full outbound block is known.
		if _, present := out.Header["User-Agent"]; !present {
			out.Header.Set("User-Agent", "Go-http-client/2.0")
		}
		pseudo := len(":method") + len(out.Method) + 32 + len(":scheme") + len("https") + 32 + len(":authority") + len(authority) + 32 + len(":path") + len(in.Path) + 32
		if err = grpcHeaderSize(out.Header, pseudo); err != nil {
			c.record(grpcErrorStatus(err))
			return
		}
		// Bound connection, exactly one invocation. No Transport.RoundTrip/pool,
		// retry, redirect client, or GetBody exists on this path.
		resp, err := cc.RoundTrip(out)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		h, err := grpcFilterHeaders(resp.Header, grpcResponseHeaderPhase, len(":status")+len(strconv.Itoa(resp.StatusCode))+32)
		if err != nil {
			c.record(grpcErrorStatus(err))
			return
		}
		compressed := h.Get("Grpc-Encoding") == "gzip"
		if compressed && !in.AcceptsGzip {
			c.record(13)
			return
		}
		valid := resp.StatusCode == 200 && len(h.Values("Content-Type")) == 1 && grpcContentType(h.Get("Content-Type"))
		if !valid {
			initial = h
			candidate, err = grpcResponseTerminal(resp.StatusCode, resp.Header, nil, 0, nil)
			if err != nil {
				c.record(grpcErrorStatus(err))
			}
			return
		}
		if len(h.Values("Grpc-Status")) > 0 {
			initial = h
			var b [1]byte
			n, re := io.ReadFull(resp.Body, b[:])
			if n > 0 || re != io.EOF {
				c.record(13)
				return
			}
			candidate, err = grpcResponseTerminal(resp.StatusCode, resp.Header, resp.Trailer, 0, nil)
		} else {
			if err = sendHeaders(h); err != nil {
				c.record(grpcErrorStatus(err))
				return
			}
			stats, err = grpcCopyEncodedMessages(grpcFlushWriter{w, rc}, resp.Body, compressed)
			partial = stats.PartialOutput
			if err != nil {
				c.record(grpcErrorStatus(err))
				var ce *grpcCopyError
				if errors.As(err, &ce) && ce.Stage == grpcCopyWrite {
					partial = true
				}
				return
			}
			candidate, err = grpcResponseTerminal(resp.StatusCode, resp.Header, resp.Trailer, stats.ReadBytes, nil)
		}
		if err != nil {
			c.record(grpcErrorStatus(err))
		}
	}
	run()
	c.stopUpload()
	<-pumpDone
	final, aborted := c.result(candidate)
	if partial {
		c.cancel()
		c.abort()
		return
	}
	if aborted {
		c.abort()
		return
	}
	// Cancellation remains armed through the final actual Flush. An abort racing
	// this decision resets this stream rather than closing its shared connection.
	if !sent {
		if err := sendHeaders(initial); err != nil {
			c.record(grpcErrorStatus(err))
			final, aborted = c.result(grpcTerminal{})
			if aborted {
				c.abort()
				return
			}
			// The oversized metadata has never reached WriteHeader. Replace it with
			// the bounded protocol-only initial block, before any body or Flush.
			if err = sendHeaders(nil); err != nil {
				c.abort()
				return
			}
		}
	}
	if initial != nil {
		// Header-status/fallback metadata was sent in its original phase.
		final.Metadata = nil
	}
	trailers, err := grpcFrontendTrailers(final)
	if err != nil {
		c.record(grpcErrorStatus(err))
		final, aborted = c.result(grpcTerminal{Status: 8})
		if aborted {
			c.abort()
			return
		}
		// Drop the entire oversized block, including its message. Never install
		// it in the ResponseWriter and never replace a missing status with 0.
		trailers, err = grpcFrontendTrailers(grpcTerminal{Status: final.Status})
		if err != nil {
			c.abort()
			return
		}
	}
	for k, vs := range trailers {
		if k == "Grpc-Status" || k == "Grpc-Message" {
			w.Header()[k] = vs
		} else {
			w.Header()[http.TrailerPrefix+k] = vs
		}
	}
	if e = rc.Flush(); e != nil {
		c.record(13)
		c.cancel()
		c.abort()
		return
	}
	if !c.finishWrites() {
		c.abort()
	}
}

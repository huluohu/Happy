package waf

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

type boundedResponse struct {
	headers       http.Header
	body          bytes.Buffer
	status, limit int
	err           error
}

func (b *boundedResponse) Header() http.Header { return b.headers }
func (b *boundedResponse) WriteHeader(code int) {
	if b.status != 0 {
		return
	}
	if code < 200 || code > 599 {
		b.err = ErrUnsupported
		return
	}
	b.status = code
}
func (b *boundedResponse) Write(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.status == 0 {
		b.WriteHeader(200)
	}
	if len(p) > b.limit-b.body.Len() {
		b.err = ErrBudget
		return 0, b.err
	}
	return b.body.Write(p)
}

// Flushing cannot release uninspected bytes. Upgrades/hijacking are unsupported.
func (*boundedResponse) Flush() {}
func callBounded(next http.Handler, b *boundedResponse, r *http.Request) {
	defer func() {
		if p := recover(); p != nil {
			if p == http.ErrAbortHandler && b.err != nil {
				return
			}
			panic(p)
		}
	}()
	next.ServeHTTP(b, r)
}
func safeCode(e error) string {
	switch {
	case errors.Is(e, ErrBudget):
		return ErrBudget.Error()
	case errors.Is(e, ErrCanceled):
		return ErrCanceled.Error()
	case errors.Is(e, ErrUnsupported):
		return ErrUnsupported.Error()
	default:
		return ErrEngine.Error()
	}
}

// Wrap is a bounded non-streaming HTTP adapter. The host must select the approved
// service/ACL/auth/CORS boundary before invoking it. It never owns management or
// authentication endpoints. observe must be nonblocking and must not call Close.
func (e *Engine) Wrap(next http.Handler, observe func(Result)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		notify := func(result Result, err error) {
			if observe == nil {
				return
			}
			if err != nil {
				result = Result{Digest: e.digest, Mode: e.policy.Mode, Blocked: true, Code: safeCode(err)}
			}
			observe(result)
		}
		fail := func(err error, status int) { notify(Result{}, err); http.Error(w, safeCode(err), status) }
		if r.URL == nil || unsupported(r.Header) || r.Method == "CONNECT" || len(r.Trailer) > 0 || len(r.Header.Values("Trailer")) > 0 {
			fail(ErrUnsupported, 415)
			return
		}
		if !headerBytes(r.Header, len(r.URL.RequestURI())+len(r.Host)+128, e.policy.MaxHeaderBytes) {
			fail(ErrBudget, 431)
			return
		}
		if r.ContentLength > int64(e.policy.MaxRequestBytes) {
			fail(ErrBudget, 413)
			return
		}
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			fail(ErrEngine, 503)
			return
		}
		select {
		case e.handlers <- struct{}{}:
		default:
			e.mu.Unlock()
			fail(ErrBudget, 503)
			return
		}
		e.wg.Add(1)
		e.mu.Unlock()
		defer e.wg.Done()
		defer func() { <-e.handlers }()
		work, cancel := context.WithTimeout(r.Context(), time.Duration(e.policy.TimeoutMillis)*time.Millisecond)
		defer cancel()
		stopRoot := context.AfterFunc(e.ctx, cancel)
		defer stopRoot()
		rc := http.NewResponseController(w)
		deadline, _ := work.Deadline()
		if rc.SetReadDeadline(deadline) != nil || rc.SetWriteDeadline(deadline) != nil {
			fail(ErrEngine, 503)
			return
		}
		done := make(chan struct{})
		stop := context.AfterFunc(work, func() { defer close(done); now := time.Now(); rc.SetReadDeadline(now); rc.SetWriteDeadline(now) })
		defer func() {
			if !stop() {
				<-done
			}
			rc.SetReadDeadline(time.Time{})
			rc.SetWriteDeadline(time.Time{})
		}()
		var body []byte
		if r.Body != nil {
			defer r.Body.Close()
			var err error
			body, err = io.ReadAll(io.LimitReader(r.Body, int64(e.policy.MaxRequestBytes)+1))
			if err != nil {
				if work.Err() != nil {
					fail(ErrCanceled, 503)
				} else {
					fail(ErrEngine, 400)
				}
				return
			}
			defer clear(body)
		}
		if len(body) > e.policy.MaxRequestBytes {
			fail(ErrBudget, 413)
			return
		}
		tx, result, err := e.Begin(work, r, body)
		if err != nil {
			status := 503
			if err == ErrUnsupported {
				status = 415
			}
			if err == ErrBudget {
				status = 413
			}
			fail(err, status)
			return
		}
		if result.Blocked {
			notify(result, nil)
			http.Error(w, "waf_blocked", 403)
			return
		}
		defer tx.Close()
		out := r.Clone(work)
		out.Body = io.NopCloser(bytes.NewReader(body))
		out.ContentLength = int64(len(body))
		out.GetBody = nil
		// Ask for identity only. A noncompliant compressed upstream response is still
		// rejected before any byte/header is delivered to the real ResponseWriter.
		out.Header.Set("Accept-Encoding", "identity")
		captured := &boundedResponse{headers: w.Header().Clone(), limit: e.policy.MaxResponseBytes}
		callBounded(next, captured, out)
		if captured.err != nil {
			fail(captured.err, 502)
			return
		}
		if work.Err() != nil {
			fail(ErrCanceled, 503)
			return
		}
		if captured.status == 0 {
			captured.status = 200
		}
		if len(captured.headers.Values("Trailer")) > 0 {
			fail(ErrUnsupported, 502)
			return
		}
		for k := range captured.headers {
			if len(k) >= len(http.TrailerPrefix) && k[:len(http.TrailerPrefix)] == http.TrailerPrefix {
				fail(ErrUnsupported, 502)
				return
			}
		}
		result, err = tx.Response(captured.status, captured.headers, captured.body.Bytes())
		if err != nil {
			fail(err, 502)
			return
		}
		notify(result, nil)
		if result.Blocked {
			http.Error(w, "waf_blocked", 403)
			return
		}
		for k, vs := range captured.headers {
			w.Header()[k] = append([]string(nil), vs...)
		}
		w.WriteHeader(captured.status)
		w.Write(captured.body.Bytes())
	})
}

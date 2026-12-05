package core

import (
	"context"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"
)

func (f *forward) textHTTPServer() *http.Server {
	policy := copySpec(f.spec)
	authority := effectiveHTTPAuthority(policy, f.l.Addr().String())
	return &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w = staticNoStoreWriter{w}
		if policy.HTTPAuth != nil {
			w = businessAuthWriter{w}
		}
		f.httpRequest()
		var cleanup func()
		complete := func(status int, body, code string, rejected bool, headers []HTTPResponseHeader) {
			if cleanup == nil {
				cleanup = bindHTTPTextResponseCancellation(w, r)
			}
			f.completeHTTPTextResponse(w, r, status, body, code, rejected, headers, cleanup)
		}
		reject := func(code string, status int) { complete(status, code+"\n", code, true, nil) }
		if r.Method == http.MethodConnect {
			w.Header().Set("Allow", "GET, HEAD")
		}
		if code, status := validateProxyRequest(policy, authority, r); status != 0 {
			reject(code, status)
			return
		}
		// Empty legacy mounts need the same strict path boundary as explicit roots.
		if _, status := proxyPath(r.URL, "/", false); status != 0 {
			reject("invalid_proxy_path", status)
			return
		}
		if _, ambiguous := businessEndpointPath(r); ambiguous {
			reject("invalid_business_auth_path", 400)
			return
		}
		if policy.HTTPAuth != nil {
			var release func()
			var allowed bool
			r, release, allowed = f.businessAuth.Load().gate(w, r, policy)
			// completeHTTPTextResponse flushes and joins its callback before this lease
			// release, and before the caller releases the selected shared request.
			defer release()
			if !allowed {
				return
			}
		}
		// Ordinary checks and responses share one callback and auth lifetime.
		// Gate-owned endpoints/challenges returned above and retain their owner.
		cleanup = bindHTTPTextResponseCancellation(w, r)
		if policy.HTTPAuth == nil && reservedAuthPath(r.URL.Path) {
			reject("404 page not found", 404)
			return
		}
		if len(r.Header.Values("Upgrade")) > 0 || connectionUpgrade(r.Header.Values("Connection")) {
			reject("upgrade_unavailable", 501)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			reject("method_unavailable", 405)
			return
		}
		if r.ContentLength != 0 || len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 {
			reject("http_text_body_denied", 400)
			return
		}
		complete(policy.HTTPText.Status, policy.HTTPText.Body, "http_text_response", false, policy.HTTPResponseHeaders)
	}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
}

func abortHTTPTextResponse(w http.ResponseWriter, r *http.Request) {
	if connection, ok := r.Context().Value(httpTransferConnectionKey{}).(*httpTransferConnection); ok && connection != nil {
		connection.abortSocket()
	} else {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now())
	}
}

// Borrow only this request and its owned connection. Joining a callback that
// has started is essential: it may not abort the next keep-alive request.
func bindHTTPTextResponseCancellation(w http.ResponseWriter, r *http.Request) func() {
	cancelled := make(chan struct{})
	stop := context.AfterFunc(r.Context(), func() { abortHTTPTextResponse(w, r); close(cancelled) })
	return func() {
		if !stop() {
			<-cancelled
		}
	}
}

func httpTextResponseCancelled(r *http.Request) bool {
	authority, _ := r.Context().Value(businessTransferAuthorityKey{}).(businessTransferAuthority)
	// The source can already be revoked before its derived cancellation callback
	// runs. Checking only r.Context would permit a false success in that interval.
	return r.Context().Err() != nil || authority.revoked()
}

// Completion is server-side final flushing, never evidence of client receipt.
// All text-owned responses have exact framing, including HEAD and rejections,
// leaving no application payload or chunk terminator to finishRequest.
func (f *forward) completeHTTPTextResponse(w http.ResponseWriter, r *http.Request, status int, body, code string, rejected bool, headers []HTTPResponseHeader, cleanup func()) {
	failed := httpTextResponseCancelled(r)
	if !failed {
		for _, row := range headers {
			w.Header().Set(row.Name, row.Value)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		if r.Method != http.MethodHead && len(body) > 0 {
			n, err := io.WriteString(w, body)
			failed = err != nil || n != len(body)
		}
		failed = failed || httpTextResponseCancelled(r)
		if !failed {
			failed = http.NewResponseController(w).Flush() != nil
		}
		failed = failed || httpTextResponseCancelled(r)
	}
	if failed {
		abortHTTPTextResponse(w, r)
	}
	cleanup()
	// Check again after joining, before classifying or releasing the auth lease.
	if !failed && httpTextResponseCancelled(r) {
		failed = true
		abortHTTPTextResponse(w, r)
	}
	if failed {
		f.httpObservation("http_text_write_failed", status, false, true)
		return
	}
	f.httpObservation(code, status, rejected, false)
}

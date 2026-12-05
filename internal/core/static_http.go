package core

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// Adapted from recovered-fragments/static/full/static_http.go; new rebuild-v1 runtime and policy.
func (f *forward) staticHTTPServer(snapshot *siteSnapshot) *http.Server {
	policy := copySpec(f.spec)
	authority := effectiveHTTPAuthority(policy, f.l.Addr().String())
	return &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		// Cover this selected handler's early responses as well as snapshot writes.
		if policy.StaticPolicy != nil && policy.StaticPolicy.CacheMode == "no-store" {
			w = staticNoStoreWriter{w}
		}
		if policy.HTTPAuth != nil {
			w = businessAuthWriter{w}
		}
		if code, status := validateStaticRequest(policy, authority, r); status != 0 {
			http.Error(w, code, status)
			return
		}
		if policy.HTTPAuth != nil {
			var release func()
			var allowed bool
			r, release, allowed = f.businessAuth.Load().gate(w, r, policy)
			defer release()
			if !allowed {
				return
			}
		}
		if reservedAuthPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		// net/http ServeContent copies from memory without observing Context. Bind
		// cancellation to this owned connection, including session revocation. A
		// write deadline alone lets net/http's error cleanup block in TLS Close,
		// whose close_notify sets a new deadline. Abort the underlying socket too.
		// Wait for an already-running callback before returning so it cannot
		// interrupt a later keep-alive request.
		cancelled := make(chan struct{})
		stop := context.AfterFunc(r.Context(), func() {
			if connection, ok := r.Context().Value(httpTransferConnectionKey{}).(*httpTransferConnection); ok && connection != nil {
				connection.abortSocket()
			} else {
				_ = controller.SetWriteDeadline(time.Now())
			}
			close(cancelled)
		})
		defer func() {
			if !stop() {
				<-cancelled
			}
		}()
		if r.Context().Err() != nil {
			return
		}
		if len(r.Header.Values("Upgrade")) > 0 || connectionUpgrade(r.Header.Values("Connection")) {
			http.Error(w, "upgrade_unavailable", 501)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method_unavailable", 405)
			return
		}
		// Validate the external path too, before producing any same-origin redirect.
		if _, e := staticRequestPath(r); e != nil {
			http.Error(w, "invalid_site_path", 400)
			return
		}
		if policy.HTTPStripPrefix && policy.HTTPPathPrefix != "" && policy.HTTPPathPrefix != "/" && r.URL.Path == policy.HTTPPathPrefix {
			target := r.URL.EscapedPath() + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			w.Header().Set("Location", target)
			w.Header().Set("Cache-Control", staticEffectiveCache(policy.StaticPolicy))
			w.WriteHeader(301)
			return
		}
		mapped, _ := staticMappedPath(r.URL, policy.HTTPPathPrefix, policy.HTTPStripPrefix)
		original := r.URL.EscapedPath()
		next := r.Clone(r.Context())
		u := *r.URL
		next.URL = &u
		next.URL.Path = mapped
		next.URL.RawPath = ""
		// Host already matched the canonical authority, including wildcard/IDNA.
		next.Host = authority
		snapshot.serveWithPolicy(staticMountWriter{ResponseWriter: w, publicPath: original, mappedPath: next.URL.EscapedPath()}, next, authority, policy.StaticPolicy)
	}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
}
func staticEffectiveCache(p *StaticSitePolicy) string {
	if p == nil {
		return "public, max-age=60, must-revalidate"
	}
	return staticCache(p)
}

// Snapshot redirects use its internal mapped path; restore only that exact
// same-origin prefix, never an arbitrary response authority or client header.
type staticMountWriter struct {
	http.ResponseWriter
	publicPath, mappedPath string
}

func (w staticMountWriter) WriteHeader(status int) {
	if status == 301 {
		location := w.Header().Get("Location")
		if strings.HasPrefix(location, w.mappedPath+"/") {
			w.Header().Set("Location", w.publicPath+strings.TrimPrefix(location, w.mappedPath))
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w staticMountWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

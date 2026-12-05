package core

import (
	"context"
	"happy.local/happy/internal/webdavservice"
	"net/http"
	"sync"
	"time"
)

type webdavRuntime struct {
	resources *webdavservice.PrivateResources
	service   *webdavservice.Service
	gateway   *Gateway
	once      sync.Once
}

// close only revokes while forward/Gateway locks are held. The dedicated waiter
// drains outside those locks before the data-root lifetime lock is released.
func (r *webdavRuntime) close() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r.service.Close(ctx)
		go func() { defer r.gateway.webdavWorkers.Done(); r.service.Close(context.Background()) }()
	})
}
func (g *Gateway) newWebDAVServer(f *forward, s Spec) (*http.Server, error) {
	resources := g.webdavResources[s.WebDAV.ResourceID]
	if resources == nil {
		return nil, fail("webdav_resource_unavailable")
	}
	svc, e := webdavservice.New(webdavservice.Config{Prefix: s.HTTPPathPrefix, ServiceID: s.WebDAV.ResourceID, Authority: g.webdavAuthority(f, copySpec(s)), Resources: resources, MaxRequestBytes: s.WebDAV.MaxRequestBytes, RequestTimeout: time.Duration(s.WebDAV.RequestTimeoutSeconds) * time.Second})
	if e != nil {
		return nil, e
	}
	g.webdavWorkers.Add(1)
	f.webdav = &webdavRuntime{service: svc, gateway: g, resources: resources}
	return &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w = businessAuthWriter{w}
		authCache(w.Header())
		if code, status := validateStaticRequest(s, effectiveHTTPAuthority(s, s.Listen), r); status != 0 {
			http.Error(w, code, status)
			return
		}
		b := f.businessAuth.Load()
		if b == nil || !b.valid() {
			http.Error(w, "business_auth_locked", 503)
			return
		}
		if reservedAuthPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		svc.ServeHTTP(w, r)
	})}, nil
}
func webdavChangeRequiresStop(before, after Spec) bool {
	return before.Enabled && after.Enabled && (before.Kind == "webdav" || after.Kind == "webdav") && digest(before) != digest(after)
}

func (r *webdavRuntime) healthy() bool {
	if r == nil || r.resources == nil {
		return false
	}
	blocked, closed := r.resources.AuthorityState()
	return !blocked && !closed
}

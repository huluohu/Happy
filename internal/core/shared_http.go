package core

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type httpRoute struct {
	owner          *sharedHTTPListener
	generation     uint64
	returnRevision uint64
	frontend       *frontendTLSRuntime
	spec           Spec
	forward        *forward
	allow          func(net.Addr) bool
}
type sharedHTTPListener struct {
	routeGeneration atomic.Uint64
	returnRevision  uint64 // guarded by mu; independent of transfer generation
	mu              sync.RWMutex
	listener        net.Listener
	server          *http.Server
	routes          []httpRoute
	refs            map[*forward]bool
	started, closed bool
	tlsEnabled      bool
	deviceGate      func() *frontendDeviceGate
	frontendTLS     atomic.Pointer[frontendTLSRuntime]
	expiry          *time.Timer
}
type httpRuleListener struct {
	group *sharedHTTPListener
	owner *forward
}

func (l *httpRuleListener) Addr() net.Addr            { return l.group.listener.Addr() }
func (l *httpRuleListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *httpRuleListener) Close() error              { l.group.release(l.owner); return nil }

type socketPeer string

func (p socketPeer) Network() string { return "tcp" }
func (p socketPeer) String() string  { return string(p) }

func newSharedHTTPListener(address string, budget chan struct{}, configurations ...*tls.Config) (*sharedHTTPListener, error) {
	if len(configurations) > 1 || len(configurations) == 1 && configurations[0] == nil {
		return nil, fail("frontend_tls_invalid")
	}
	l, e := net.Listen("tcp4", address)
	if e != nil {
		return nil, e
	}
	h := &sharedHTTPListener{refs: map[*forward]bool{}}
	h.listener = &cappedListener{Listener: l, allow: h.admit, local: make(chan struct{}, 64), global: budget}
	h.server = &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	configureHTTPTransferConnections(h.server)
	if len(configurations) == 1 {
		h.server.TLSConfig = configurations[0].Clone()
		h.server.TLSConfig.NextProtos = []string{"http/1.1"}
		h.listener = newFrontendProtocolListener(h.listener, h.server.TLSConfig)
		h.tlsEnabled = true
	}
	return h, nil
}
func (h *sharedHTTPListener) healthy() bool { h.mu.RLock(); defer h.mu.RUnlock(); return !h.closed }
func (h *sharedHTTPListener) admit(peer net.Addr) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, r := range h.routes {
		if r.spec.Enabled && r.forward != nil && (r.allow == nil || r.allow(peer)) {
			return true
		}
	}
	return false
}
func (h *sharedHTTPListener) release(f *forward) {
	h.mu.Lock()
	delete(h.refs, f)
	last := len(h.refs) == 0 && !h.closed
	if last {
		h.closed = true
	}
	h.mu.Unlock()
	if last {
		h.failed()
	}
}
func (h *sharedHTTPListener) publish(routes []httpRoute) {
	sort.Slice(routes, func(i, j int) bool {
		return len(httpRoutePrefix(routes[i].spec)) > len(httpRoutePrefix(routes[j].spec))
	})
	h.mu.Lock()
	changed := wildcardRouteScopeChanged(h.routes, routes)
	if !sameHTTPReturnRoutes(h.routes, routes) {
		h.returnRevision++
	}
	oldForwards := map[*forward]bool{}
	if changed {
		h.routeGeneration.Add(1)
		for _, entry := range h.routes {
			if entry.forward != nil {
				oldForwards[entry.forward] = true
			}
		}
	}
	for index := range routes {
		routes[index].owner = h
		routes[index].generation = h.routeGeneration.Load()
		routes[index].returnRevision = h.returnRevision
	}
	h.routes = routes
	start := !h.started && !h.closed && len(h.refs) > 0
	if start {
		h.started = true
	}
	h.mu.Unlock()
	for f := range oldForwards {
		f.invalidateHTTPRequests()
	}
	if start {
		go func() {
			h.server.Serve(h.listener)
			h.failed()
		}()
	}
}

// Listener failure invalidates every rule lease, including hijacked sockets and
// upstream streams which http.Server.Close alone cannot own.
func (h *sharedHTTPListener) installFrontendRuntime(runtime *frontendTLSRuntime) bool {
	h.mu.Lock()
	if h.closed || !runtime.live(time.Now()) {
		h.mu.Unlock()
		return false
	}
	previous := h.frontendTLS.Load()
	if h.expiry != nil {
		h.expiry.Stop()
	}
	h.frontendTLS.Store(runtime)
	if !runtime.expires.IsZero() {
		h.armFrontendExpiryLocked(runtime)
	}
	removed := false
	if previous != nil {
		for _, host := range append(append([]string{}, previous.policy.HTTPHosts...), previous.policy.RedirectHosts...) {
			found := false
			for _, next := range append(append([]string{}, runtime.policy.HTTPHosts...), runtime.policy.RedirectHosts...) {
				if next == host && frontendPlaintextMode(previous.policy, Spec{HTTPHost: host + ":1"}) == frontendPlaintextMode(runtime.policy, Spec{HTTPHost: host + ":1"}) {
					found = true
				}
			}
			if !found {
				removed = true
			}
		}
	}
	h.mu.Unlock()
	if removed {
		if listener, ok := h.listener.(*frontendProtocolListener); ok {
			listener.closePlaintext()
		}
	}
	return true
}

// Recheck wall time and provider revocation at a bounded cadence; a forward
// system-clock adjustment must not leave an already-open tunnel authorized.
func (h *sharedHTTPListener) armFrontendExpiryLocked(runtime *frontendTLSRuntime) {
	delay := time.Until(runtime.expires)
	if delay > time.Second {
		delay = time.Second
	}
	if delay < 0 {
		delay = 0
	}
	h.expiry = time.AfterFunc(delay, func() {
		h.mu.Lock()
		if h.closed || h.frontendTLS.Load() != runtime {
			h.mu.Unlock()
			return
		}
		if !runtime.live(time.Now()) {
			h.mu.Unlock()
			h.failRuntime(runtime)
			return
		}
		h.armFrontendExpiryLocked(runtime)
		h.mu.Unlock()
	})
}
func (h *sharedHTTPListener) failed() { h.failRuntime(nil) }
func (h *sharedHTTPListener) failRuntime(expected *frontendTLSRuntime) {
	h.mu.Lock()
	if expected != nil && (h.closed || h.frontendTLS.Load() != expected) {
		h.mu.Unlock()
		return
	}
	if h.expiry != nil {
		h.expiry.Stop()
		h.expiry = nil
	}
	h.closed = true
	refs := make([]*forward, 0, len(h.refs))
	for f := range h.refs {
		refs = append(refs, f)
	}
	h.mu.Unlock()
	h.listener.Close()
	h.server.Close()
	for _, f := range refs {
		f.close()
	}
}
func (h *sharedHTTPListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.deviceGate != nil {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if !h.deviceGate().allows(host, h.listener.Addr().String(), r.TLS, time.Now()) {
			http.Error(w, "device_certificate_required", http.StatusForbidden)
			return
		}
	}
	h.mu.RLock()
	protected := false
	for _, entry := range h.routes {
		if entry.spec.HTTPAuth != nil {
			protected = true
			break
		}
	}
	h.mu.RUnlock()
	reserved, ambiguous := businessEndpointPath(r)
	if protected || reserved {
		w = businessAuthWriter{w}
		authCache(w.Header())
	}

	if current := h.frontendTLS.Load(); current != nil && !current.live(time.Now()) {
		go h.failRuntime(current)
		http.Error(w, "frontend_tls_locked", 503)
		return
	}
	if h.tlsEnabled && r.TLS == nil {
		current := h.frontendTLS.Load()
		host, _, e := net.SplitHostPort(r.Host)
		allowed := false
		if current != nil && e == nil {
			for _, value := range append(append([]string{}, current.policy.HTTPHosts...), current.policy.RedirectHosts...) {
				if domainPatternRank(host, value) > 0 {
					allowed = true
				}
			}
		}
		if !allowed {
			http.Error(w, "plaintext_not_approved", http.StatusUpgradeRequired)
			return
		}
	}
	if r.TLS != nil {
		host, _, e := net.SplitHostPort(r.Host)
		if e != nil || r.TLS.ServerName == "" || !frontendSNIEqual(host, r.TLS.ServerName) {
			http.Error(w, "tls_host_not_matched", 421)
			return
		}
		if active := h.frontendTLS.Load(); active != nil && active.native != nil && !active.native.activeHost(host, time.Now()) {
			http.Error(w, "frontend_acme_host_unavailable", 503)
			return
		}
	}

	h.mu.RLock()
	routes := h.routes
	closed := h.closed
	h.mu.RUnlock()
	if closed {
		http.Error(w, "rule_unavailable", 503)
		return
	}
	if ambiguous {
		http.Error(w, "invalid_business_auth_path", 400)
		return
	}
	entry, code, status, allow := selectSharedHTTPRoute(routes, r)
	if status != 0 {
		if allow != "" {
			w.Header().Set("Allow", allow)
		}
		http.Error(w, code, status)
		return
	}
	entry.frontend = h.frontendTLS.Load()
	serveHTTPRule(w, r, entry)
}

func serveHTTPRule(w http.ResponseWriter, r *http.Request, entry httpRoute) {
	if entry.forward != nil && entry.forward.accessLogs != nil {
		entry.forward.accessLogs.wrap(entry.spec.Name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveHTTPRuleInner(w, r, entry) })).ServeHTTP(w, r)
		return
	}
	serveHTTPRuleInner(w, r, entry)
}
func serveHTTPRuleInner(w http.ResponseWriter, r *http.Request, entry httpRoute) {
	if entry.allow != nil && !entry.allow(socketPeer(r.RemoteAddr)) {
		if entry.forward != nil {
			entry.forward.httpRequest()
			entry.forward.httpObservation("source_not_allowed", 403, true, false)
		}
		http.Error(w, "source_not_allowed", 403)
		return
	}
	f := entry.forward
	if !entry.spec.Enabled || f == nil {
		http.Error(w, "rule_unavailable", 503)
		return
	}
	if reservedAuthPath(r.URL.Path) && entry.spec.HTTPAuth == nil {
		authCache(w.Header())
		http.NotFound(w, r)
		return
	}
	ctx, done, ok := f.beginSharedRequest(r.Context())
	if !ok {
		http.Error(w, "rule_unavailable", 503)
		return
	}
	defer done()
	if entry.owner != nil && entry.generation != entry.owner.routeGeneration.Load() {
		http.Error(w, "rule_unavailable", 503)
		return
	}
	if h := entry.owner; h != nil {
		h.mu.RLock()
		if !h.closed && entry.returnRevision == h.returnRevision && entry.frontend != nil && entry.frontend == h.frontendTLS.Load() && entry.frontend.live(time.Now()) {
			ctx = context.WithValue(ctx, businessReturnScopeKey{}, businessReturnScope{
				listener: h, forward: f, frontend: entry.frontend, revision: entry.returnRevision,
			})
		}
		h.mu.RUnlock()
	}
	if serveFrontendPlaintext(w, r.WithContext(ctx), entry, entry.frontend) {
		return
	}
	f.server.Handler.ServeHTTP(w, r.WithContext(ctx))
	return
}

func (f *forward) beginSharedRequest(parent context.Context) (context.Context, func(), bool) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	if f.httpCancels == nil {
		f.httpCancels = map[context.Context]context.CancelFunc{}
	}
	f.httpCancels[ctx] = cancel
	f.mu.Unlock()
	return ctx, func() { cancel(); f.mu.Lock(); delete(f.httpCancels, ctx); f.mu.Unlock() }, true
}
func (g *Gateway) prepareForward(s Spec, approvedDNS ...bool) (*forward, error) {
	if len(approvedDNS) > 1 {
		return nil, fail("backend_dns_invalid")
	}
	var dnsFence *backendDNSFence
	if hasBackendAuthority(s) {
		if len(approvedDNS) == 1 && approvedDNS[0] {
			if g.backendDNSFences == nil {
				g.backendDNSFences = map[string]*backendDNSFence{}
			}
			g.backendDNSFences[s.Name] = &backendDNSFence{}
		} else if !g.backendDNSActivationAllowedLocked(s) {
			return nil, fail("backend_dns_requires_stop")
		}
		dnsFence = g.backendDNSFenceLocked(s.Name)
	}
	if s.Kind == "grpc" {
		return g.prepareGRPCForwardLocked(s)
	}
	if _, exists := g.frontendPolicyLocked(s.Listen); exists && !isHTTPService(s) {
		return nil, fail("frontend_tls_protocol_conflict")
	}
	if !isHTTPService(s) {
		f, e := newForward(s, g.connectionBudget, filepath.Join(filepath.Dir(g.path), "sites"))
		if e == nil && f.server != nil && g.accessLogs != nil {
			f.server.Handler = g.accessLogs.wrap(s.Name, f.server.Handler)
		}
		return f, e
	}
	var site *siteSnapshot
	if s.Kind == "static" {
		var e error
		site, e = loadSite(filepath.Join(filepath.Dir(g.path), "sites"), s.Site)
		if e != nil {
			return nil, e
		}
		if site.digest != s.SiteDigest {
			return nil, fail("site_changed")
		}
		if e = validateStaticPolicySnapshot(site, s.StaticPolicy); e != nil {
			return nil, e
		}
	}
	if g.httpListeners == nil {
		g.httpListeners = map[string]*sharedHTTPListener{}
	}
	for address, h := range g.httpListeners {
		if !h.healthy() {
			delete(g.httpListeners, address)
		}
	}
	h := g.httpListeners[s.Listen]
	if h == nil {
		var e error
		h, e = g.newFrontendHTTPListenerLocked(s)
		if e != nil {
			return nil, e
		}
		g.httpListeners[s.Listen] = h
	}
	f := &forward{backendDNSFence: dnsFence, accessLogs: g.accessLogs, shared: h, spec: copySpec(s), target: s.Target, kind: serviceKind(s), tunnels: map[*websocketTunnel]bool{}, conns: map[net.Conn]bool{}}
	f.l = &httpRuleListener{group: h, owner: f}
	var e error
	if s.Kind == "webdav" {
		f.server, e = g.newWebDAVServer(f, s)
	} else if site != nil {
		f.server = f.staticHTTPServer(site)
	} else {
		f.server, e = f.httpServer()
	}
	if e != nil {
		f.close()
		return nil, e
	}
	if e := g.attachWAFLocked(f, s); e != nil {
		f.close()
		return nil, e
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		f.close()
		return nil, net.ErrClosed
	}
	h.refs[f] = true
	h.mu.Unlock()
	return f, nil
}
func (g *Gateway) syncHTTPListenersLocked() {
	g.syncGRPCFrontendTLSLocked()
	for address, h := range g.httpListeners {
		if h.tlsEnabled {
			policy, ok := g.frontendPolicyLocked(address)
			if !ok {
				g.stopFrontendListenerLocked(address)
				continue
			}
			if _, e := g.frontendRuntimeLocked(policy); e != nil {
				g.stopFrontendListenerLocked(address)
				continue
			}
		}
		if !h.healthy() {
			delete(g.httpListeners, address)
			continue
		}
		routes := []httpRoute{}
		for _, s := range g.state.Services {
			if !isHTTPService(s) || s.Listen != address {
				continue
			}
			f := g.forwards[s.Name]
			if f != nil && f.shared != h {
				f = nil
			}
			routes = append(routes, httpRoute{spec: copySpec(s), forward: f, allow: sourceAdmission(s)})
		}
		h.publish(routes)
	}
}

// Only match-shape changes alter wildcard/exact precedence. Independent stop /
// re-enable retains reservations and is owned by the existing forward lifetime.
func wildcardRouteScopeChanged(before, after []httpRoute) bool {
	hasWildcard := false
	signature := func(rows []httpRoute) string {
		values := make([]string, 0, len(rows))
		for _, row := range rows {
			host, _, _ := net.SplitHostPort(row.spec.HTTPHost)
			if isWildcardDomain(host) {
				hasWildcard = true
			}
			values = append(values, row.spec.Name+"\x00"+httpRouteAuthority(row.spec)+"\x00"+httpRoutePrefix(row.spec))
		}
		sort.Strings(values)
		return strings.Join(values, "\n")
	}
	old, next := signature(before), signature(after)
	return hasWildcard && old != next
}
func (f *forward) invalidateHTTPRequests() {
	f.mu.Lock()
	f.revision++
	transfers := f.httpTransferSnapshotLocked()
	// Cancel before releasing admission. CancelFunc only marks the context and
	// schedules AfterFunc callbacks; it does not wait for them or close sockets.
	// A request not yet in the lease snapshot must see cancellation at begin.
	for _, cancel := range f.httpCancels {
		cancel()
	}
	tunnels := make([]*websocketTunnel, 0, len(f.tunnels))
	for tunnel := range f.tunnels {
		tunnels = append(tunnels, tunnel)
	}
	f.mu.Unlock()
	f.abortHTTPTransfers("http_transfer_aborted", transfers)
	for _, tunnel := range tunnels {
		tunnel.Close()
	}
}

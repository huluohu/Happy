package core

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

// A scope identifies the real selected route, not a path-prefix approximation.
// Task 2's return intents retain only this bounded identity and a target string.
type businessReturnScope struct {
	listener *sharedHTTPListener
	forward  *forward
	frontend *frontendTLSRuntime
	revision uint64
}

type businessReturnScopeKey struct{}

func businessReturnScopeFrom(r *http.Request) (businessReturnScope, bool) {
	scope, ok := r.Context().Value(businessReturnScopeKey{}).(businessReturnScope)
	return scope, ok
}

// A complete Spec digest and forward identity form a canonical entry. Counting
// entries makes equivalent reorderings equal, including equal-length mounts.
func sameHTTPReturnRoutes(before, after []httpRoute) bool {
	if len(before) != len(after) {
		return false
	}
	type identity struct {
		spec    string
		forward *forward
	}
	counts := make(map[identity]int, len(before))
	for _, entry := range before {
		counts[identity{digest(entry.spec), entry.forward}]++
	}
	for _, entry := range after {
		key := identity{digest(entry.spec), entry.forward}
		if counts[key] == 0 {
			return false
		}
		counts[key]--
	}
	return true
}

// The shared dispatch contract is deliberately unchanged: singleton validation
// belongs to its rule, while multi-rule rejections have no arbitrary owner.
func selectSharedHTTPRoute(routes []httpRoute, r *http.Request) (httpRoute, string, int, string) {
	// A single active rule retains its existing validation/status/diagnostic
	// contract. Multi-rule rejects without one selected owner are not attributed
	// to an arbitrary sibling.
	if len(routes) == 1 && routes[0].spec.Enabled && routes[0].forward != nil {
		entry := routes[0]
		return entry, "", 0, ""
	}
	if r.Method == http.MethodConnect {
		allow := ""
		for _, entry := range routes {
			if authorityPatternRank(r.Host, httpRouteAuthority(entry.spec)) > 0 && (httpAction(entry.spec) == "redirect" || isHTTPText(entry.spec)) {
				allow = "GET, HEAD"
				break
			}
		}
		return httpRoute{}, "connect_unavailable", 405, allow
	}
	if r.URL.IsAbs() || r.URL.Opaque != "" {
		return httpRoute{}, "invalid_proxy_request", 400, ""
	}
	rank := 0
	for _, entry := range routes {
		if score := authorityPatternRank(r.Host, httpRouteAuthority(entry.spec)); score > rank {
			rank = score
		}
	}
	known, strict := false, false
	for _, entry := range routes {
		if rank > 0 && authorityPatternRank(r.Host, httpRouteAuthority(entry.spec)) == rank {
			known = true
			if httpRoutePrefix(entry.spec) != "/" {
				strict = true
			}
		}
	}
	if !known {
		return httpRoute{}, "host_not_matched", 421, ""
	}
	if strict {
		staticSelected := false
		for _, entry := range routes {
			prefix := httpRoutePrefix(entry.spec)
			if rank > 0 && authorityPatternRank(r.Host, httpRouteAuthority(entry.spec)) == rank && (prefix == "/" || r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/")) {
				staticSelected = entry.spec.Kind == "static" || entry.spec.Kind == "webdav"
				break
			}
		}
		var status int
		if staticSelected {
			_, status = staticMappedPath(r.URL, "/", false)
		} else {
			_, status = proxyPath(r.URL, "/", false)
		}
		if status != 0 {
			return httpRoute{}, "invalid_proxy_path", 400, ""
		}
	}
	for _, entry := range routes {
		if rank == 0 || authorityPatternRank(r.Host, httpRouteAuthority(entry.spec)) != rank {
			continue
		}
		prefix := httpRoutePrefix(entry.spec)
		if prefix != "/" && r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
			continue
		}
		return entry, "", 0, ""
	}
	return httpRoute{}, "path_not_matched", 404, ""
}

// The caller holds h.mu.RLock. Never call business valid/currentSession/live here:
// those may acquire g.mu, while publication already uses the opposite g -> h order.
func (h *sharedHTTPListener) returnOwnerLocked(r *http.Request, b *businessAuthRuntime, scope businessReturnScope, target string) bool {
	if h.closed || b == nil || scope.listener != h || scope.forward == nil || scope.frontend == nil || scope.revision != h.returnRevision || scope.frontend != h.frontendTLS.Load() || !scope.frontend.live(time.Now()) || scope.forward.businessAuth.Load() != b {
		return false
	}
	// This is only an ownership check. Target eligibility/query policy belongs to
	// the return-intent layer; do not retain or clone the original Request/body.
	if len(target) == 0 || len(target) > 8192 || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return false
	}
	parsed, err := url.ParseRequestURI(target)
	if err != nil || parsed.IsAbs() || parsed.Opaque != "" || parsed.Host != "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	candidate := &http.Request{
		Method: http.MethodGet, Host: r.Host, RemoteAddr: r.RemoteAddr,
		URL: &url.URL{Path: parsed.Path, RawPath: parsed.RawPath, RawQuery: parsed.RawQuery, ForceQuery: parsed.ForceQuery},
	}
	if _, ambiguous := businessEndpointPath(candidate); ambiguous {
		return false
	}
	entry, _, status, _ := selectSharedHTTPRoute(h.routes, candidate)
	if status != 0 || !entry.spec.Enabled || entry.forward != scope.forward || entry.spec.HTTPAuth == nil || entry.forward.businessAuth.Load() != b {
		return false
	}
	if entry.allow != nil && !entry.allow(socketPeer(candidate.RemoteAddr)) {
		return false
	}
	validate := validateProxyRequest
	if entry.spec.Kind == "static" {
		validate = validateStaticRequest
	}
	_, status = validate(entry.spec, httpRouteAuthority(entry.spec), candidate)
	return status == 0
}

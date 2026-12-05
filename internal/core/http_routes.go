package core

import "strings"

func httpRoutePrefix(s Spec) string {
	if s.HTTPPathPrefix == "" {
		return "/"
	}
	return s.HTTPPathPrefix
}
func httpRouteAuthority(s Spec) string { return strings.ToLower(effectiveHTTPAuthority(s, s.Listen)) }
func sameHTTPBinding(a, b Spec) bool {
	return serviceKind(a) == serviceKind(b) && a.Listen == b.Listen && httpRouteAuthority(a) == httpRouteAuthority(b) && httpRoutePrefix(a) == httpRoutePrefix(b)
}
func sharedHTTPPair(a, b Spec) bool {
	return isHTTPService(a) && isHTTPService(b) && a.Listen == b.Listen
}

// Matching edits can shadow or release another rule, including stopped match
// reservations. Existing bindings can still be independently stopped/re-enabled.
func (g *Gateway) sharedHTTPAuthorityLocked(p Principal, s Spec) error {
	var before *Spec
	for _, old := range g.state.Services {
		if old.Name == s.Name {
			v := old
			before = &v
			break
		}
	}
	if n := g.nativeSharedTLS; n != nil && (s.Listen == n.listen || n.rules[s.Name] != ([32]byte{}) || n.certs[s.Name]) {
		return fail("frontend_acme_native_profile_locked")
	}
	if before != nil && sameHTTPBinding(*before, s) {
		return nil
	}
	for _, other := range g.state.Services {
		if other.Name == s.Name || !isHTTPService(other) {
			continue
		}
		affected := isHTTPService(s) && s.Listen == other.Listen
		if before != nil && isHTTPService(*before) && before.Listen == other.Listen {
			affected = true
		}
		if affected && !auditAccess(p, other.Name) {
			return fail("shared_http_scope_required")
		}
	}
	return nil
}

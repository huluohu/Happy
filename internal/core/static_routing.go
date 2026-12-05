package core

import (
	"net/http"
	"net/url"
	"strings"
)

// Static filenames may contain escaped spaces, question marks and fragments.
// Retain the stricter static separator/traversal boundary without applying the
// proxy's configured-path character grammar to immutable asset names.
func staticMappedPath(u *url.URL, prefix string, strip bool) (string, int) {
	name, e := staticRequestPath(&http.Request{URL: u})
	if e != nil {
		return "", 400
	}
	if prefix != "" && prefix != "/" && name != prefix && !strings.HasPrefix(name, prefix+"/") {
		return "", 404
	}
	if strip && prefix != "" && prefix != "/" {
		name = strings.TrimPrefix(name, prefix)
		if name == "" {
			name = "/"
		}
	}
	return name, 0
}
func validateStaticRequest(policy Spec, authority string, r *http.Request) (string, int) {
	if r.Method == http.MethodConnect {
		return "connect_unavailable", 405
	}
	if r.URL.IsAbs() || r.URL.Opaque != "" {
		return "invalid_site_request", 400
	}
	if policy.HTTPHost != "" && authorityPatternRank(r.Host, authority) == 0 {
		return "host_not_matched", 421
	}
	if policy.HTTPHost == "" && r.Host != authority {
		return "invalid_site_request", 400
	}
	if _, status := staticMappedPath(r.URL, policy.HTTPPathPrefix, policy.HTTPStripPrefix); status != 0 {
		return "invalid_site_path", status
	}
	return "", 0
}

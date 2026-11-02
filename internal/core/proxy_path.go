package core

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

func cleanProxyPath(path string) bool {
	if !utf8.ValidString(path) || !strings.HasPrefix(path, "/") || strings.Contains(path, "//") || strings.ContainsAny(path, "\\%?#") {
		return false
	}
	for _, r := range path {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func validateHTTPPath(s Spec) error {
	if s.HTTPPathPrefix == "" && !s.HTTPStripPrefix {
		return nil
	}
	if serviceKind(s) != "http" || len(s.HTTPPathPrefix) > 256 || !cleanProxyPath(s.HTTPPathPrefix) || s.HTTPPathPrefix != "/" && strings.HasSuffix(s.HTTPPathPrefix, "/") {
		return fail("invalid_http_path_policy")
	}
	return nil
}

// URL.Path is decoded by net/http. Check EscapedPath before matching so encoded
// separators and double-decoding cannot move a request across the rule boundary.
// Only configured rules add this restriction; the legacy empty rule is unchanged.
func proxyPath(u *url.URL, prefix string, strip bool) (string, int) {
	if prefix == "" {
		return u.Path, 0
	}
	escaped := strings.ToLower(u.EscapedPath())
	if len(u.Path) > 8192 || !cleanProxyPath(u.Path) || strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") || strings.Contains(escaped, "%25") {
		return "", 400
	}
	if prefix != "/" && u.Path != prefix && !strings.HasPrefix(u.Path, prefix+"/") {
		return "", 404
	}
	if !strip || prefix == "/" {
		return u.Path, 0
	}
	path := strings.TrimPrefix(u.Path, prefix)
	if path == "" {
		path = "/"
	}
	return path, 0
}

func httpPathEqual(a, b Spec) bool {
	return a.HTTPPathPrefix == b.HTTPPathPrefix && a.HTTPStripPrefix == b.HTTPStripPrefix
}

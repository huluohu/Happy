package core

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

func httpAction(s Spec) string {
	if s.HTTPAction == "" {
		return "proxy"
	}
	return s.HTTPAction
}
func redirectQueryValid(raw string) bool {
	if len(raw) > 4096 || strings.ContainsAny(raw, "\\#\r\n\t") {
		return false
	}
	values, e := url.ParseQuery(raw)
	if e != nil {
		return false
	}
	safe := func(value string) bool {
		if !utf8.ValidString(value) {
			return false
		}
		for _, r := range value {
			if unicode.IsControl(r) {
				return false
			}
		}
		return true
	}
	for key, items := range values {
		if !safe(key) {
			return false
		}
		for _, item := range items {
			if !safe(item) {
				return false
			}
		}
	}
	return true
}
func validateHTTPRedirect(s Spec) error {
	action := httpAction(s)
	if action != "proxy" && action != "redirect" && action != "text" {
		return fail("invalid_http_redirect_policy")
	}
	if serviceKind(s) != "http" || action != "redirect" {
		if s.HTTPAction != "" && serviceKind(s) != "http" || s.HTTPRedirectURL != "" || s.HTTPRedirectStatus != 0 || s.HTTPRedirectQuery != "" {
			return fail("invalid_http_redirect_policy")
		}
		return nil
	}
	if s.HTTPStripPrefix || s.HTTPPreserveHost || forwardingMode(s) != "strip" || s.UpstreamScheme != "" || s.TLSRootPEM != "" || s.TLSServerName != "" || s.WebSocket || s.WebSocketMaxSeconds != 0 {
		return fail("invalid_http_redirect_policy")
	}
	switch s.HTTPRedirectStatus {
	case 301, 302, 303, 307, 308:
	default:
		return fail("invalid_http_redirect_policy")
	}
	if s.HTTPRedirectQuery != "drop" && s.HTTPRedirectQuery != "preserve" {
		return fail("invalid_http_redirect_policy")
	}
	raw := s.HTTPRedirectURL
	if len(raw) == 0 || len(raw) > 2048 || strings.ContainsAny(raw, "\\#") {
		return fail("invalid_http_redirect_policy")
	}
	for _, r := range raw {
		if r <= 32 || r >= 127 {
			return fail("invalid_http_redirect_policy")
		}
	}
	u, _, e := parseRedirectURL(raw)
	if e != nil || u.Scheme != "http" && u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host != s.Target || u.Fragment != "" || u.ForceQuery {
		return fail("invalid_http_redirect_policy")
	}
	if _, _, ok := targetEndpoint(s); !ok {
		return fail("invalid_http_redirect_policy")
	}
	if u.Path == "" || strings.ContainsAny(u.Path, "{}") {
		return fail("invalid_http_redirect_policy")
	}
	if _, status := proxyPath(u, "/", false); status != 0 || !redirectQueryValid(u.RawQuery) {
		return fail("invalid_http_redirect_policy")
	}
	if s.HTTPRedirectQuery == "preserve" && u.RawQuery != "" {
		return fail("invalid_http_redirect_policy")
	}
	_, listenPort, _ := net.SplitHostPort(s.Listen)
	_, targetPort, _ := net.SplitHostPort(s.Target)
	if listenPort != "" && listenPort == targetPort {
		return fail("redirect_loop")
	}
	return nil
}
func (f *forward) redirectHTTPServer() *http.Server {
	policy := copySpec(f.spec)
	authority := effectiveHTTPAuthority(policy, f.l.Addr().String())
	return &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.httpRequest()
		reject := func(code string, status int) {
			f.httpObservation(code, status, true, false)
			http.Error(w, code, status)
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			w.Header().Set("Allow", "GET, HEAD")
		}
		if code, status := validateProxyRequest(policy, authority, r); status != 0 {
			reject(code, status)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			reject("redirect_method_denied", 405)
			return
		}
		if len(r.Header.Values("Upgrade")) > 0 || connectionUpgrade(r.Header.Values("Connection")) {
			reject("upgrade_unavailable", 501)
			return
		}
		if _, status := proxyPath(r.URL, "/", false); status != 0 {
			reject("invalid_proxy_path", 400)
			return
		}
		if !redirectQueryValid(r.URL.RawQuery) {
			reject("invalid_redirect_query", 400)
			return
		}
		if len(r.Header.Values("Cookie")) > 0 || len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Proxy-Authorization")) > 0 || len(r.Header.Values("X-Happy-Session")) > 0 {
			reject("redirect_credentials_denied", 403)
			return
		}
		if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			reject("redirect_body_denied", 400)
			return
		}
		location, status := renderRedirectLocation(policy, r.URL)
		if status != 0 {
			reject("redirect_location_too_large", status)
			return
		}
		w.Header().Set("Location", location)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Length", "0")
		f.httpObservation("redirect_response", policy.HTTPRedirectStatus, false, false)
		w.WriteHeader(policy.HTTPRedirectStatus)
	})}
}

// Cookie host scope ignores ports. An explicitly fixed URL must never send a
// browser to this management realm on another port. This trusted startup host
// matches the management server's canonical Host; it is not an API permission.
func validateRedirectManagementHost(s Spec, host string) error {
	if httpAction(s) != "redirect" {
		return nil
	}
	target, _, e := net.SplitHostPort(s.Target)
	if e == nil && strings.EqualFold(target, host) {
		return fail("redirect_management_host_reserved")
	}
	return nil
}
func canonicalManagementHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4() != nil && ip.String() == host
	}
	if len(host) == 0 || len(host) > 253 || host != strings.ToLower(host) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

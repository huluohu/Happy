package core

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type HTTPCORSPolicy struct {
	Origins        []string `json:"origins"`
	Methods        []string `json:"methods"`
	RequestHeaders []string `json:"requestHeaders,omitempty"`
	ExposeHeaders  []string `json:"exposeHeaders,omitempty"`
}

func copyCORS(p *HTTPCORSPolicy) *HTTPCORSPolicy {
	if p == nil {
		return nil
	}
	q := *p
	q.Origins = append([]string(nil), p.Origins...)
	q.Methods = append([]string(nil), p.Methods...)
	q.RequestHeaders = append([]string(nil), p.RequestHeaders...)
	q.ExposeHeaders = append([]string(nil), p.ExposeHeaders...)
	return &q
}
func canonicalCORS(p *HTTPCORSPolicy) *HTTPCORSPolicy {
	q := copyCORS(p)
	if q != nil {
		for i := range q.RequestHeaders {
			if validCORSHeader(q.RequestHeaders[i]) {
				q.RequestHeaders[i] = strings.ToLower(q.RequestHeaders[i])
			}
		}
		for i := range q.ExposeHeaders {
			if validCORSExposeHeader(q.ExposeHeaders[i]) {
				q.ExposeHeaders[i] = strings.ToLower(q.ExposeHeaders[i])
			}
		}
		sort.Strings(q.ExposeHeaders)
		sort.Strings(q.Origins)
		sort.Strings(q.Methods)
		sort.Strings(q.RequestHeaders)
	}
	return q
}
func corsEqual(a, b *HTTPCORSPolicy) bool {
	x, _ := json.Marshal(canonicalCORS(a))
	y, _ := json.Marshal(canonicalCORS(b))
	return string(x) == string(y)
}
func validCORSOrigin(raw string) bool {
	if len(raw) > 300 || len(raw) == 0 {
		return false
	}
	for _, r := range raw {
		if r < 33 || r > 126 {
			return false
		}
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != raw || strings.ContainsAny(raw, "%#\\") || u.Host != strings.ToLower(u.Host) {
		return false
	}
	host := u.Hostname()
	authority := host
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" || ip.Is4In6() || ip.String() != host {
			return false
		}
		if ip.Is6() {
			authority = "[" + host + "]"
		}
	} else {
		labels := strings.Split(host, ".")
		last := labels[len(labels)-1]
		numeric := true
		for _, c := range last {
			if c < '0' || c > '9' {
				numeric = false
			}
		}
		if numeric {
			return false
		}
		if strings.HasPrefix(last, "0x") {
			hex := true
			for _, c := range last[2:] {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
					hex = false
				}
			}
			if hex {
				return false
			}
		}
		if len(host) > 253 {
			return false
		}
		for _, label := range strings.Split(host, ".") {
			if strings.HasPrefix(label, "xn--") || len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return false
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return false
				}
			}
		}
	}
	if port := u.Port(); port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || u.Scheme == "http" && n == 80 || u.Scheme == "https" && n == 443 {
			return false
		}
		authority += ":" + port
	}
	return u.Host == authority
}
func allowedCORSHeader(name string) bool {
	return name == "content-type" || strings.HasPrefix(name, "x-") && name != "x-content-type-options" && name != "x-frame-options" && allowedResponseHeader(name)
}
func validCORSHeader(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if r > 127 {
			return false
		}
	}
	return allowedCORSHeader(strings.ToLower(name))
}
func containsCORS(items []string, value string) bool {
	for _, item := range items {
		if item == value {
			return true
		}
	}
	return false
}
func validateCORS(s Spec) error {
	p := s.HTTPCORS
	if p == nil {
		return nil
	}
	if serviceKind(s) != "http" || httpAction(s) != "proxy" || len(p.Origins) < 1 || len(p.Origins) > 8 || len(p.Methods) < 1 || len(p.Methods) > 7 || len(p.RequestHeaders) > 8 || len(p.ExposeHeaders) > 8 {
		return fail("invalid_http_cors_policy")
	}
	seen := map[string]bool{}
	for _, v := range p.Origins {
		if !validCORSOrigin(v) || seen[v] {
			return fail("invalid_http_cors_policy")
		}
		seen[v] = true
	}
	seen = map[string]bool{}
	for _, v := range p.Methods {
		if !containsCORS([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, v) || seen[v] {
			return fail("invalid_http_cors_policy")
		}
		seen[v] = true
	}
	seen = map[string]bool{}
	for _, v := range p.RequestHeaders {
		name := strings.ToLower(v)
		if !validCORSHeader(v) || seen[name] {
			return fail("invalid_http_cors_policy")
		}
		seen[name] = true
	}
	seen = map[string]bool{}
	for _, v := range p.ExposeHeaders {
		name := strings.ToLower(v)
		if !validCORSExposeHeader(v) || seen[name] {
			return fail("invalid_http_cors_policy")
		}
		seen[name] = true
	}
	return nil
}
func addCORSVary(h http.Header, tokens ...string) {
	for _, token := range tokens {
		found := false
		for _, value := range h.Values("Vary") {
			for _, part := range strings.Split(value, ",") {
				if strings.TrimSpace(part) == "*" || strings.EqualFold(strings.TrimSpace(part), token) {
					found = true
				}
			}
		}
		if !found {
			h.Add("Vary", token)
		}
	}
}
func stripCORS(h http.Header) {
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "access-control-") {
			delete(h, name)
		}
	}
}

// No Origin means ordinary HTTP remains governed by the existing ACL; CORS is
// browser response-sharing, never authentication or a replacement for CSRF policy.
func corsRequest(w http.ResponseWriter, r *http.Request, p *HTTPCORSPolicy) (handled bool, code string, status int) {
	if p == nil {
		return false, "", 0
	}
	origin := r.Header.Values("Origin")
	rm := r.Header.Values("Access-Control-Request-Method")
	rh := r.Header.Values("Access-Control-Request-Headers")
	deny := func(status int) (bool, string, int) {
		addCORSVary(w.Header(), "Origin")
		if r.Method == "OPTIONS" {
			addCORSVary(w.Header(), "Access-Control-Request-Method", "Access-Control-Request-Headers")
		}
		w.Header().Set("Cache-Control", "no-store")
		return true, "cors_request_denied", status
	}
	if len(origin) == 0 {
		if len(rm) > 0 || len(rh) > 0 {
			return deny(400)
		}
		return false, "", 0
	}
	if len(origin) != 1 || !validCORSOrigin(origin[0]) {
		return deny(400)
	}
	if !containsCORS(p.Origins, origin[0]) {
		return deny(403)
	}
	for _, name := range []string{"Cookie", "Authorization", "Proxy-Authorization", "X-Happy-Session"} {
		if len(r.Header.Values(name)) > 0 {
			return deny(403)
		}
	}
	if len(rm) > 0 || len(rh) > 0 {
		if r.Method != "OPTIONS" || len(rm) != 1 || len(rh) > 1 || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			return deny(400)
		}
		if !containsCORS(p.Methods, rm[0]) {
			return deny(403)
		}
		names := []string{}
		seen := map[string]bool{}
		if len(rh) > 0 {
			if len(rh[0]) > 600 {
				return deny(400)
			}
			for _, part := range strings.Split(rh[0], ",") {
				for _, c := range part {
					if c > 127 {
						return deny(400)
					}
				}
				name := strings.ToLower(strings.Trim(part, " \t"))
				if !validCORSHeader(name) || seen[name] || len(names) >= 8 {
					return deny(400)
				}
				if !containsCORS(canonicalCORS(p).RequestHeaders, name) {
					return deny(403)
				}
				seen[name] = true
				names = append(names, name)
			}
		}
		sort.Strings(names)
		addCORSVary(w.Header(), "Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Access-Control-Allow-Origin", origin[0])
		w.Header().Set("Access-Control-Allow-Methods", strings.Join(p.Methods, ", "))
		if len(names) > 0 {
			w.Header().Set("Access-Control-Allow-Headers", strings.Join(names, ", "))
		}
		w.Header().Set("Access-Control-Max-Age", "0")
		w.WriteHeader(204)
		return true, "cors_preflight", 204
	}
	if !containsCORS(p.Methods, r.Method) {
		return deny(403)
	}
	return false, "", 0
}
func applyCORSResponse(r *http.Response, p *HTTPCORSPolicy) {
	if p == nil || r.StatusCode == 101 {
		return
	}
	stripCORS(r.Header)
	addCORSVary(r.Header, "Origin")
	if r.Request != nil {
		origin := r.Request.Header.Values("Origin")
		if len(origin) == 1 {
			for _, approved := range p.Origins {
				if approved == origin[0] {
					r.Header.Set("Access-Control-Allow-Origin", approved)
					if len(p.ExposeHeaders) > 0 {
						r.Header.Set("Access-Control-Expose-Headers", strings.Join(p.ExposeHeaders, ", "))
					}
					break
				}
			}
		}
	}
}

// Additional public reads, not arbitrary standard/sensitive header disclosure.
func validCORSExposeHeader(raw string) bool {
	if len(raw) == 0 || len(raw) > 64 {
		return false
	}
	for _, r := range raw {
		if r > 127 {
			return false
		}
	}
	name := strings.ToLower(raw)
	switch name {
	case "etag", "content-disposition", "content-range", "accept-ranges":
		return true
	}
	if !strings.HasPrefix(name, "x-") || name == "x-frame-options" || name == "x-content-type-options" || !allowedResponseHeader(name) {
		return false
	}
	for _, prefix := range []string{"x-key", "x-token", "x-secret", "x-session", "x-credential"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	for _, part := range strings.Split(name[2:], "-") {
		switch part {
		case "key", "keys", "token", "tokens", "secret", "secrets", "session", "sessions", "sessionid", "credential", "credentials", "password", "passwords", "passwd", "pwd", "cookie", "cookies", "auth", "authorization", "authentication", "apikey", "accesstoken", "refreshtoken", "clientsecret", "privatekey", "bearer", "bearertoken", "authtoken", "signature", "signatures", "nonce", "csrf", "xsrf":
			return false
		}
	}
	return true
}

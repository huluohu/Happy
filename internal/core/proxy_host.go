package core

import (
	"net"
	"net/http/httputil"
	"strconv"
	"strings"
)

func forwardingMode(s Spec) string {
	if s.HTTPForwardHeaders == "" {
		return "strip"
	}
	return s.HTTPForwardHeaders
}
func validateHTTPHost(s Spec) error {
	if !isHTTPService(s) {
		if s.HTTPHost != "" || s.HTTPPreserveHost || s.HTTPForwardHeaders != "" {
			return fail("invalid_http_host_policy")
		}
		return nil
	}
	if s.Kind == "static" && (s.HTTPPreserveHost || s.HTTPForwardHeaders != "") {
		return fail("invalid_http_host_policy")
	}
	if mode := forwardingMode(s); mode != "strip" && mode != "socket-v1" {
		return fail("invalid_http_host_policy")
	}
	if s.HTTPHost == "" {
		return nil
	}
	host, port, e := net.SplitHostPort(s.HTTPHost)
	_, listenPort, ok := literalEndpoint(s.Listen)
	if e != nil || !ok || port != strconv.Itoa(listenPort) || len(host) > 253 || host != strings.ToLower(host) || net.ParseIP(host) != nil || strings.HasSuffix(host, ".localhost") {
		return fail("invalid_http_host_policy")
	}
	if isWildcardDomain(host) {
		canonical, e := canonicalBusinessPattern(host)
		if e != nil || canonical != host || s.Network != nil && s.Network.HTTPAuthority != "" {
			return fail("invalid_http_host_policy")
		}
		return nil
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return fail("invalid_http_host_policy")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fail("invalid_http_host_policy")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fail("invalid_http_host_policy")
			}
		}
	}
	if s.Network != nil && s.Network.HTTPAuthority != "" {
		return fail("invalid_http_host_policy")
	}
	return nil
}
func effectiveHTTPAuthority(s Spec, fallback string) string {
	if s.HTTPHost != "" {
		return s.HTTPHost
	}
	if s.Network != nil && s.Network.HTTPAuthority != "" {
		return s.Network.HTTPAuthority
	}
	return fallback
}
func httpRequestPolicyEqual(a, b Spec) bool {
	return httpTextEqual(a.HTTPText, b.HTTPText) && httpTransferEqual(a.HTTPTransfer, b.HTTPTransfer) && plaintextEqual(a.HTTPPlaintext, b.HTTPPlaintext) && corsEqual(a.HTTPCORS, b.HTTPCORS) && responseHeadersEqual(a.HTTPResponseHeaders, b.HTTPResponseHeaders) && httpAction(a) == httpAction(b) && a.HTTPRedirectURL == b.HTTPRedirectURL && a.HTTPRedirectStatus == b.HTTPRedirectStatus && a.HTTPRedirectQuery == b.HTTPRedirectQuery && a.HTTPHost == b.HTTPHost && a.HTTPPreserveHost == b.HTTPPreserveHost && forwardingMode(a) == forwardingMode(b)
}
func needsManagementGuard(s Spec) bool {
	return s.Kind == "grpc" || isHTTPService(s) || forwardingIPv6(s) || s.Network != nil || s.HTTPHost != "" || s.HTTPPreserveHost || forwardingMode(s) == "socket-v1"
}

// Socket admission and routing never read a client proxy chain. Remove common
// real-client/original-routing aliases too, rather than leaving another trusted
// identity/routing input after the standard Forwarded fields were removed.
func rewriteProxyHeaders(p *httputil.ProxyRequest, s Spec) {
	for name := range p.Out.Header {
		n := strings.ToLower(name)
		remove := n == "forwarded" || strings.HasPrefix(n, "x-forwarded-")
		switch n {
		case "x-real-ip", "x-original-url", "x-rewrite-url", "x-original-host", "x-original-proto", "client-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip", "x-envoy-external-address":
			remove = true
		}
		if remove {
			delete(p.Out.Header, name)
		}
	}
	if forwardingMode(s) == "socket-v1" {
		p.SetXForwarded()
		if s.HTTPHost != "" {
			if authority, ok := concreteMatchedAuthority(p.In.Host, s.HTTPHost); ok {
				p.Out.Header.Set("X-Forwarded-Host", authority)
			} else {
				p.Out.Header.Del("X-Forwarded-Host")
			}
		}
	}
	if s.HTTPPreserveHost {
		p.Out.Host = p.In.Host
		if s.HTTPHost != "" {
			if authority, ok := concreteMatchedAuthority(p.In.Host, s.HTTPHost); ok {
				p.Out.Host = authority
			} else {
				p.Out.Host = p.Out.URL.Host
			}
		}
	}
}

func plaintextEqual(a, b *HTTPPlaintextPolicy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

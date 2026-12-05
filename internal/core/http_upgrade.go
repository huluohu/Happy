package core

import (
	"net"
	"net/http"
	"net/url"
)

// Nil is legacy inheritance. A nonnil object makes even explicit inheritance
// reviewable and distinguishable from an old client dropping the policy.
type HTTPPlaintextPolicy struct {
	Mode  string `json:"mode"`
	Query string `json:"query"`
}
type FrontendTLSRouteReview struct {
	Service           string `json:"service"`
	Host              string `json:"host"`
	Prefix            string `json:"prefix"`
	Enabled           bool   `json:"enabled"`
	Plaintext         string `json:"plaintext"`
	PreviousPlaintext string `json:"previousPlaintext"`
	Query             string `json:"query"`
}

func validateHTTPPlaintext(s Spec) error {
	if s.HTTPPlaintext == nil {
		return nil
	}
	if !isHTTPService(s) || s.HTTPHost == "" {
		return fail("invalid_http_plaintext_policy")
	}
	switch s.HTTPPlaintext.Mode {
	case "inherit", "redirect":
		if s.HTTPPlaintext.Query != "preserve" && s.HTTPPlaintext.Query != "drop" {
			return fail("invalid_http_plaintext_policy")
		}
	case "deny":
		if s.HTTPPlaintext.Query != "" {
			return fail("invalid_http_plaintext_policy")
		}
	default:
		return fail("invalid_http_plaintext_policy")
	}
	if s.HTTPPlaintext.Mode == "redirect" && httpAction(s) == "redirect" {
		return fail("invalid_http_plaintext_policy")
	}
	return nil
}
func frontendPlaintextMode(policy frontendTLSPolicy, s Spec) string {
	host, _, e := net.SplitHostPort(s.HTTPHost)
	if e != nil {
		return "deny"
	}
	mode := "deny"
	for _, value := range policy.HTTPHosts {
		if host == value {
			mode = "allow"
		}
	}
	for _, value := range policy.RedirectHosts {
		if host == value {
			mode = "redirect"
		}
	}
	if s.HTTPPlaintext != nil {
		if s.HTTPPlaintext.Mode == "deny" {
			return "deny"
		}
		if mode == "allow" && s.HTTPPlaintext.Mode == "redirect" {
			return "redirect"
		}
	}
	return mode
}
func upgradeQuery(s Spec) string {
	if s.HTTPPlaintext != nil && s.HTTPPlaintext.Query == "drop" {
		return "drop"
	}
	return "preserve"
}

// Only actual plaintext reaches this policy. All target authority comes from
// the approved route, never request or forwarded headers; no target connection.
func serveFrontendPlaintext(w http.ResponseWriter, r *http.Request, entry httpRoute, runtime *frontendTLSRuntime) bool {
	if r.TLS != nil {
		return false
	}
	if runtime == nil && entry.spec.HTTPPlaintext == nil {
		return false
	}
	mode := "deny"
	if runtime != nil {
		mode = frontendPlaintextMode(runtime.policy, entry.spec)
	}
	if mode == "allow" {
		return false
	}
	f := entry.forward
	f.httpRequest()
	reject := func(code string, status int) {
		f.httpObservation(code, status, true, false)
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, code, status)
	}
	if mode == "deny" {
		reject("plaintext_not_approved", 426)
		return true
	}
	authority := httpRouteAuthority(entry.spec)
	validateRequest := validateProxyRequest
	if serviceKind(entry.spec) == "static" {
		validateRequest = validateStaticRequest
	}
	if code, status := validateRequest(entry.spec, authority, r); status != 0 {
		reject(code, status)
		return true
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		reject("redirect_method_denied", 405)
		return true
	}
	if len(r.Header.Values("Upgrade")) > 0 || connectionUpgrade(r.Header.Values("Connection")) {
		reject("wss_required", 426)
		return true
	}
	path := proxyPath
	if serviceKind(entry.spec) == "static" {
		path = staticMappedPath
	}
	if _, status := path(r.URL, "/", false); status != 0 {
		reject("invalid_proxy_path", 400)
		return true
	}
	if !redirectQueryValid(r.URL.RawQuery) {
		reject("invalid_redirect_query", 400)
		return true
	}
	for _, header := range []string{"Cookie", "Authorization", "Proxy-Authorization", "X-Happy-Session"} {
		if len(r.Header.Values(header)) > 0 {
			reject("redirect_credentials_denied", 403)
			return true
		}
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		reject("redirect_body_denied", 400)
		return true
	}
	concrete, ok := concreteMatchedAuthority(r.Host, authority)
	if !ok {
		reject("host_not_matched", 421)
		return true
	}
	target := url.URL{Scheme: "https", Host: concrete, Path: r.URL.Path, RawPath: r.URL.RawPath}
	if upgradeQuery(entry.spec) == "preserve" {
		target.RawQuery = r.URL.RawQuery
		target.ForceQuery = r.URL.ForceQuery
	}
	location := target.String()
	if len(location) > 8192 {
		reject("redirect_location_too_large", 400)
		return true
	}
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Length", "0")
	f.httpObservation("redirect_response", 308, false, false)
	w.WriteHeader(308)
	return true
}

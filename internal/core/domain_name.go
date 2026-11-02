package core

import (
	"net"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

var businessIDNA = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.ValidateLabels(true), idna.StrictDomainName(true), idna.BidiRule(), idna.VerifyDNSLength(true))

// Canonicalize configuration input only. Wire callers separately enforce ASCII.
// No DNS lookup, confusable folding, wildcard expansion or target selection.
func canonicalBusinessDomain(value string) (string, error) {
	bad := func() (string, error) { return "", fail("invalid_http_host_policy") }
	if value == "" || len(value) > 1024 || !utf8.ValidString(value) {
		return bad()
	}
	value = strings.TrimSuffix(value, ".")
	if norm.NFKC.String(value) != norm.NFC.String(value) {
		return bad()
	}
	for _, r := range value {
		if r != '.' && r != '-' && !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsNumber(r) {
			return bad()
		}
	}
	name, e := businessIDNA.ToASCII(value)
	if e != nil {
		return bad()
	}
	name = strings.ToLower(name)
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil || strings.HasSuffix(name, ".localhost") {
		return bad()
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return bad()
	}
	numeric := true
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return bad()
		}
		for _, c := range label {
			if c < '0' || c > '9' {
				numeric = false
			}
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return bad()
			}
		}
	}
	if numeric || numericDomainEnding(labels[len(labels)-1]) {
		return bad()
	}
	return name, nil
}
func canonicalBusinessAuthority(value string) (string, error) {
	host, port, e := net.SplitHostPort(value)
	if e != nil {
		return "", fail("invalid_http_host_policy")
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1024 || n > 65535 || strconv.Itoa(n) != port {
		return "", fail("invalid_http_host_policy")
	}
	host, e = canonicalBusinessPattern(host)
	if e != nil {
		return "", e
	}
	return net.JoinHostPort(host, port), nil
}
func asciiDomain(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] >= 128 {
			return false
		}
	}
	return true
}
func legacyBusinessDomain(value string) bool {
	return !strings.Contains(value, "*") && asciiDomain(value) && validateHTTPHost(Spec{Kind: "http", Listen: "127.0.0.1:18080", HTTPHost: value + ":18080"}) == nil
}

// Existing literal legacy identity is retained only if the stored expected name
// cannot use the new profile. It never gains Unicode/trailing-dot aliases.
func wireDomainEqual(actual, expected string) bool {
	if !asciiDomain(actual) {
		return false
	}
	canonical, e := canonicalBusinessDomain(expected)
	if e != nil {
		return asciiDomain(expected) && legacyBusinessDomain(strings.ToLower(expected)) && strings.EqualFold(actual, expected)
	}
	value, e := canonicalBusinessDomain(actual)
	return e == nil && value == canonical
}
func wireAuthorityEqual(actual, expected string) bool {
	a, ap, e := net.SplitHostPort(actual)
	if e != nil {
		return false
	}
	b, bp, e := net.SplitHostPort(expected)
	if e != nil || ap != bp {
		return false
	}
	// Literal authority belongs to the unchanged network policy, not IDNA.
	if net.ParseIP(b) != nil {
		return actual == expected
	}
	return wireDomainEqual(a, b)
}
func (g *Gateway) unchangedDomainLocked(s Spec) bool {
	for _, old := range g.state.Services {
		if old.Name == s.Name && old.Kind == "http" && s.Kind == "http" && old.HTTPHost == s.HTTPHost {
			return true
		}
	}
	return false
}
func canonicalFrontendDomainDraft(d FrontendTLSDraft, existing []string) (FrontendTLSDraft, error) {
	normalize := func(value string) (string, error) {
		host, e := canonicalBusinessPattern(value)
		if e != nil {
			for _, old := range existing {
				if old == value && legacyBusinessDomain(old) {
					return old, nil
				}
			}
		}
		return host, e
	}
	list := func(values []string) ([]string, error) {
		if values == nil {
			return nil, nil
		}
		out := make([]string, len(values))
		for i, value := range values {
			v, e := normalize(value)
			if e != nil {
				return nil, e
			}
			out[i] = v
		}
		return out, nil
	}
	var e error
	if d.HTTPHosts, e = list(d.HTTPHosts); e != nil {
		return d, e
	}
	if d.RedirectHosts, e = list(d.RedirectHosts); e != nil {
		return d, e
	}
	rows := make([]FrontendTLSCertificateDraft, len(d.Certificates))
	for i, row := range d.Certificates {
		rows[i] = row
		if rows[i].Hosts, e = list(row.Hosts); e != nil {
			return d, e
		}
	}
	d.Certificates = rows
	return d, nil
}

// WHATWG hosts ending in a decimal/hex number are treated as IPv4 candidates
// by browsers, even though net.ParseIP deliberately accepts only strict IPv4.
func numericDomainEnding(label string) bool {
	if label == "" {
		return false
	}
	digits := label
	base16 := strings.HasPrefix(label, "0x")
	if base16 {
		digits = label[2:]
	}
	for _, c := range digits {
		if c >= '0' && c <= '9' {
			continue
		}
		if base16 && c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

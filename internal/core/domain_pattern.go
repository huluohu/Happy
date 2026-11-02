package core

import (
	"crypto/x509"
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

func isWildcardDomain(value string) bool { return strings.HasPrefix(value, "*.") }
func canonicalBusinessPattern(value string) (string, error) {
	if !strings.Contains(value, "*") {
		return canonicalBusinessDomain(value)
	}
	if !isWildcardDomain(value) || strings.Count(value, "*") != 1 {
		return "", fail("invalid_http_host_policy")
	}
	suffix, e := canonicalBusinessDomain(value[2:])
	if e != nil || len(suffix)+2 > 253 {
		return "", fail("invalid_http_host_policy")
	}
	public, _ := publicsuffix.PublicSuffix(suffix)
	if suffix == public {
		return "", fail("invalid_http_host_policy")
	}
	return "*." + suffix, nil
}

// Rank is only for pattern routing/cert selection. Never use for concrete
// SNI/Host equality or expression approval membership.
func domainPatternRank(actual, pattern string) int {
	if !isWildcardDomain(pattern) {
		if wireDomainEqual(actual, pattern) {
			return 2
		}
		return 0
	}
	if !asciiDomain(actual) {
		return 0
	}
	name, e := canonicalBusinessDomain(actual)
	if e != nil {
		return 0
	}
	canonical, e := canonicalBusinessPattern(pattern)
	if e != nil {
		return 0
	}
	suffix := canonical[1:]
	if !strings.HasSuffix(name, suffix) {
		return 0
	}
	label := strings.TrimSuffix(name, suffix)
	if label == "" || strings.Contains(label, ".") {
		return 0
	}
	return 1
}
func authorityPatternRank(actual, pattern string) int {
	host, port, e := net.SplitHostPort(actual)
	if e != nil {
		return 0
	}
	expected, approved, e := net.SplitHostPort(pattern)
	if e != nil || port != approved {
		return 0
	}
	if !isWildcardDomain(expected) {
		if wireAuthorityEqual(actual, pattern) {
			return 2
		}
		return 0
	}
	return domainPatternRank(host, expected)
}
func concreteMatchedAuthority(actual, pattern string) (string, bool) {
	if authorityPatternRank(actual, pattern) == 0 {
		return "", false
	}
	host, port, _ := net.SplitHostPort(pattern)
	if !isWildcardDomain(host) {
		return pattern, true
	}
	concrete, _, _ := net.SplitHostPort(actual)
	concrete, e := canonicalBusinessDomain(concrete)
	if e != nil {
		return "", false
	}
	return net.JoinHostPort(concrete, port), true
}
func certCoversPattern(cert *x509.Certificate, pattern string) bool {
	if !isWildcardDomain(pattern) {
		return cert.VerifyHostname(pattern) == nil
	}
	canonical, e := canonicalBusinessPattern(pattern)
	if e != nil {
		return false
	}
	for _, san := range cert.DNSNames {
		if isWildcardDomain(san) {
			name, e := canonicalBusinessPattern(san)
			if e == nil && name == canonical && cert.VerifyHostname("happy-wildcard-check."+canonical[2:]) == nil {
				return true
			}
		}
	}
	return false
}
func stateHasWildcards(state diskState) bool {
	specs := func(rows []Spec) bool {
		for _, s := range rows {
			host, _, _ := net.SplitHostPort(s.HTTPHost)
			if isWildcardDomain(host) {
				return true
			}
		}
		return false
	}
	if specs(state.Services) {
		return true
	}
	for _, snapshot := range state.Snapshots {
		if specs(snapshot.Services) {
			return true
		}
	}
	for _, row := range state.TLSListeners {
		for _, host := range row.Hosts {
			if isWildcardDomain(host) {
				return true
			}
		}
	}
	return false
}
func domainPatternSchema(state *diskState) {
	if stateHasWildcards(*state) && state.Schema < 8 {
		state.Schema = 8
	}
}

// Package managementorigin validates an operator-selected native TLS authority.
package managementorigin

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func Parse(raw string) (*url.URL, error) {
	return parse(raw, false, false)
}

// ParsePrivateHTTPSProvider admits one explicitly selected literal RFC 1918
// provider, including its conventional HTTPS port. Management listeners and
// loopback provider modes continue to require unprivileged ports.
func ParsePrivateHTTPSProvider(raw string) (*url.URL, error) {
	return parse(raw, true, true)
}

// ParsePinnedDNSProvider validates a TLS name, not a dial address. Use only
// when a separately verified literal address is the actual transport target.
func ParsePinnedDNSProvider(raw string) (*url.URL, error) {
	u, e := parse(raw, false, true)
	if e != nil {
		return nil, e
	}
	host := u.Hostname()
	last := host[strings.LastIndexByte(host, '.')+1:]
	named := strings.ContainsAny(last, "abcdefghijklmnopqrstuvwxyz")
	if _, e = netip.ParseAddr(host); e == nil || !strings.Contains(host, ".") || !named || strings.HasSuffix(host, ".localhost") {
		return nil, errors.New("management_origin_invalid")
	}
	return u, nil
}

func parse(raw string, privateProvider, allowHTTPSPort bool) (*url.URL, error) {
	bad := errors.New("management_origin_invalid")
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawFragment != "" {
		return nil, bad
	}
	host, port, e := net.SplitHostPort(u.Host)
	if e != nil || host == "" || host != strings.ToLower(host) || len(host) > 253 {
		return nil, bad
	}
	n, e := strconv.Atoi(port)
	if e != nil || (n < 1024 && !(allowHTTPSPort && n == 443)) || n > 65535 || strconv.Itoa(n) != port {
		return nil, bad
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if !ip.Is4() || ip.String() != host || (privateProvider && !ip.IsPrivate()) {
			return nil, bad
		}
	} else {
		if privateProvider {
			return nil, bad
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, bad
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return nil, bad
				}
			}
		}
	}
	if raw != "https://"+net.JoinHostPort(host, port) {
		return nil, bad
	}
	return u, nil
}

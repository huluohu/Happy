package cloudstorage

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

var pinnedPublicDownloadHost = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{1,251})[a-z0-9]$`)
var nonPublicDownloadNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func validPinnedDownloadOrigin(raw string, excluded ...string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Host != u.Hostname() || !pinnedPublicDownloadHost.MatchString(u.Host) ||
		!strings.Contains(u.Host, ".") || strings.Contains(u.Host, "..") || net.ParseIP(u.Host) != nil ||
		u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		raw != u.String() || slices.Contains(excluded, raw) {
		return "", ErrInvalid
	}
	return raw, nil
}

func isPinnedPublicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range nonPublicDownloadNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func newPinnedPublicBodyHTTP(origin string, audited http.RoundTripper) *http.Client {
	if audited != nil {
		return providerHTTP(audited)
	}
	host := strings.TrimPrefix(origin, "https://")
	dialer := net.Dialer{Timeout: 5 * time.Second}
	return providerHTTP(&http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxConnsPerHost: 2,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			name, port, err := net.SplitHostPort(address)
			if err != nil || name != host || port != "443" {
				return nil, ErrScope
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
			if err != nil || len(ips) == 0 || len(ips) > 32 {
				return nil, ErrProvider
			}
			for i, ip := range ips {
				// Host tables and resolvers may return an IPv4-mapped address
				// even for an ip4 lookup. Validate and dial the same IPv4 value.
				ips[i] = ip.Unmap()
				if !isPinnedPublicIPv4(ips[i]) {
					return nil, ErrScope
				}
			}
			for _, ip := range ips {
				if conn, e := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); e == nil {
					return conn, nil
				}
			}
			return nil, ErrProvider
		}})
}

package oidcauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// NetworkPolicy is an explicit host authorization boundary, not auto-discovery.
// Each exact outbound HTTPS endpoint must have 1..8 approved unicast IP pins.
// The integrator must obtain approval for private/loopback pins just as public
// pins. No DNS, proxy, redirects or metadata-selected destinations are used.
type NetworkPolicy struct {
	Endpoints map[string][]netip.Addr
	RootCAs   *x509.CertPool
}

func httpsURL(s string) (*url.URL, error) {
	u, e := url.Parse(s)
	if e != nil || len(s) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || strings.Contains(u.Host, "%") {
		return nil, ErrConfig
	}
	if p := u.Port(); p != "" {
		if _, e := net.LookupPort("tcp", p); e != nil {
			return nil, ErrConfig
		}
	}
	return u, nil
}
func validRedirect(s string) bool {
	u, e := url.Parse(s)
	if e != nil || len(s) > 2048 || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip, e := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && e == nil && ip.IsLoopback() && u.Port() != ""
}
func discoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}
func pinnedTransport(policy NetworkPolicy, endpoints []string) (*http.Transport, error) {
	pins := map[string][]netip.Addr{}
	for _, s := range endpoints {
		u, e := httpsURL(s)
		if e != nil {
			return nil, e
		}
		ips := policy.Endpoints[s]
		if len(ips) == 0 || len(ips) > 8 {
			return nil, ErrConfig
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		host := net.JoinHostPort(u.Hostname(), port)
		for _, ip := range ips {
			if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" || ip.Is4In6() {
				return nil, ErrConfig
			}
		}
		if old, ok := pins[host]; ok {
			if len(old) != len(ips) {
				return nil, ErrConfig
			}
			for i, ip := range old {
				if ip != ips[i] {
					return nil, ErrConfig
				}
			}
		} else {
			pins[host] = append([]netip.Addr(nil), ips...)
		}
	}
	roots := policy.RootCAs
	if roots != nil {
		roots = roots.Clone()
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 32 * 1024, MaxConnsPerHost: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, DisableCompression: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		ips := pins[addr]
		if len(ips) == 0 {
			return nil, ErrInvalid
		}
		_, port, e := net.SplitHostPort(addr)
		if e != nil {
			return nil, ErrInvalid
		}
		for _, ip := range ips {
			conn, e := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			if e == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, ErrInvalid
	}}, nil
}

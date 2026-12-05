package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"strconv"
	"strings"
	"time"
)

func upstreamScheme(s Spec) string {
	if s.UpstreamScheme == "https" {
		return "https"
	}
	return "http"
}
func tlsPolicyEqual(a, b Spec) bool {
	return upstreamScheme(a) == upstreamScheme(b) && a.TLSRootPEM == b.TLSRootPEM && a.TLSServerName == b.TLSServerName
}
func upstreamTLSConfig(s Spec) (*tls.Config, error) {
	if s.UpstreamScheme != "" && s.UpstreamScheme != "http" && s.UpstreamScheme != "https" {
		return nil, fail("invalid_tls_policy")
	}
	if upstreamScheme(s) != "https" {
		if s.TLSRootPEM != "" || s.TLSServerName != "" {
			return nil, fail("invalid_tls_policy")
		}
		return nil, nil
	}
	if serviceKind(s) != "http" || len(s.TLSServerName) > 253 {
		return nil, fail("invalid_tls_policy")
	}
	host, _, e := net.SplitHostPort(s.Target)
	if e != nil {
		return nil, fail("invalid_tls_policy")
	}
	name := s.TLSServerName
	if name == "" {
		name = host
	}
	if net.ParseIP(name) == nil {
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, fail("invalid_tls_policy")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
					return nil, fail("invalid_tls_policy")
				}
			}
		}
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
	if s.TLSRootPEM != "" {
		if len(s.TLSRootPEM) > 16<<10 {
			return nil, fail("invalid_tls_roots")
		}
		pool := x509.NewCertPool()
		rest := []byte(s.TLSRootPEM)
		count := 0
		for len(bytes.TrimSpace(rest)) > 0 {
			if !bytes.HasPrefix(bytes.TrimSpace(rest), []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, fail("invalid_tls_roots")
			}
			block, next := pem.Decode(rest)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, fail("invalid_tls_roots")
			}
			cert, e := x509.ParseCertificate(block.Bytes)
			if e != nil {
				return nil, fail("invalid_tls_roots")
			}
			pool.AddCert(cert)
			rest = next
			count++
			if count > 8 {
				return nil, fail("invalid_tls_roots")
			}
		}
		if count == 0 {
			return nil, fail("invalid_tls_roots")
		}
		config.RootCAs = pool
	}
	return config, nil
}
func preflightTarget(s Spec) error { return preflightTargetContext(context.Background(), s) }
func preflightTargetContext(ctx context.Context, s Spec) error {
	// Configuration proves only local policy/listening, never upstream health.
	if s.Kind == "grpc" {
		return validateGRPCSpec(s)
	}
	if s.BackendPool != nil {
		return preflightBackendPool(ctx, s)
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if s.Kind == "udp" {
		return nil
	} // Policy validation cannot prove UDP delivery; send nothing before approval.
	config, e := upstreamTLSConfig(s)
	if e != nil {
		return e
	}
	target := s.Target
	if s.BackendDNS != nil {
		if e := checkBackendDNSPins(ctx, s); e != nil {
			return e
		}
		a, p, ok := backendDNSTarget(s)
		if !ok {
			return fail("backend_dns_invalid")
		}
		target = net.JoinHostPort(a.String(), strconv.Itoa(p))
	}
	a, _, ok := parseBackendEndpoint(target)
	if !ok {
		return fail("target_unreachable")
	}
	network := backendTCPNetwork(a)
	dialCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	dialer := &net.Dialer{Timeout: 500 * time.Millisecond}
	code := "target_unreachable"
	var c net.Conn
	if config != nil {
		code = "tls_target_unverified"
		c, e = (&tls.Dialer{NetDialer: dialer, Config: config}).DialContext(dialCtx, network, target)
	} else {
		c, e = dialer.DialContext(dialCtx, network, target)
	}
	if e != nil {
		return fail(code)
	}
	if e = dialCtx.Err(); e != nil {
		c.Close()
		return e
	}
	return c.Close()
}

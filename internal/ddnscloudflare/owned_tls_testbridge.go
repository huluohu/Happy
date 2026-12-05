//go:build happy_owned_tls_test

package ddnscloudflare

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"strconv"
	"time"
)

// BindOwnedTLSFixtureForTest is absent from ordinary production builds.
// Call only on a fresh, unpublished client. Logical URLs and policy stay fixed.
func BindOwnedTLSFixtureForTest(c *Client, address string, trustPEM []byte) error {
	host, port, e := net.SplitHostPort(address)
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || host != "127.0.0.1" || n < 1024 || n > 65535 || strconv.Itoa(n) != port || c == nil || c.http == nil || len(trustPEM) == 0 || len(trustPEM) > 64<<10 {
		return ErrInvalid
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		return ErrInvalid
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(trustPEM) {
		return ErrInvalid
	}
	next := tr.Clone()
	next.TLSClientConfig.RootCAs = pool
	next.TLSClientConfig.ServerName = "api.cloudflare.com"
	next.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != "api.cloudflare.com:443" {
			return nil, ErrInvalid
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", address)
	}
	tr.CloseIdleConnections()
	copyClient := *c.http
	copyClient.Transport = next
	c.http = &copyClient
	return nil
}

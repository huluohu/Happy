package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"happy.local/happy/internal/managementorigin"
	"io"
	"net"
	"net/http"
	"time"
)

// This probe is independent of the Gateway, private input custody and server key.
func checkManagementHTTPS(address, origin, caPath string) error {
	bad := errors.New("management_not_ready")
	u, e := managementorigin.Parse(origin)
	if e != nil || !validManagementAddress(address) {
		return bad
	}
	_, port, _ := net.SplitHostPort(address)
	if u.Port() != port {
		return bad
	}
	var roots *x509.CertPool
	if caPath != "" {
		raw, e := readManagementPublicCA(caPath)
		if e != nil {
			return bad
		}
		roots = x509.NewCertPool()
		remaining := bytes.TrimSpace(raw)
		count := 0
		for len(remaining) > 0 {
			if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
				return bad
			}
			block, rest := pem.Decode(remaining)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return bad
			}
			c, e := x509.ParseCertificate(block.Bytes)
			if e != nil {
				return bad
			}
			roots.AddCert(c)
			count++
			if count > 128 {
				return bad
			}
			remaining = bytes.TrimSpace(rest)
		}
		if count == 0 {
			return bad
		}
	}
	d := net.Dialer{Timeout: time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", address)
	}, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname()}, DisableKeepAlives: true, ResponseHeaderTimeout: time.Second, MaxResponseHeaderBytes: 4096}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequest("GET", origin+"/health/ready", nil)
	if e != nil {
		return bad
	}
	res, e := client.Do(req)
	if e != nil {
		return bad
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return bad
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 129))
	if e != nil || len(raw) > 128 || !bytes.Equal(bytes.TrimSpace(raw), []byte(`{"status":"ready"}`)) {
		return bad
	}
	return nil
}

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
func localManagementProbeTransport(address, origin, caPath string) (*http.Transport, error) {
	bad := errors.New("management_not_ready")
	u, e := managementorigin.Parse(origin)
	if e != nil || !validManagementAddress(address) {
		return nil, bad
	}
	_, port, _ := net.SplitHostPort(address)
	if u.Port() != port {
		return nil, bad
	}
	var roots *x509.CertPool
	if caPath != "" {
		raw, e := readManagementPublicCA(caPath)
		if e != nil {
			return nil, bad
		}
		roots = x509.NewCertPool()
		remaining := bytes.TrimSpace(raw)
		count := 0
		for len(remaining) > 0 {
			if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, bad
			}
			block, rest := pem.Decode(remaining)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, bad
			}
			c, e := x509.ParseCertificate(block.Bytes)
			if e != nil {
				return nil, bad
			}
			roots.AddCert(c)
			count++
			if count > 128 {
				return nil, bad
			}
			remaining = bytes.TrimSpace(rest)
		}
		if count == 0 {
			return nil, bad
		}
	}
	d := net.Dialer{Timeout: time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", address)
	}, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname()}, DisableKeepAlives: true, ResponseHeaderTimeout: time.Second, MaxResponseHeaderBytes: 4096}
	return transport, nil
}

func checkManagementHTTPS(address, origin, caPath string) error {
	transport, e := localManagementProbeTransport(address, origin, caPath)
	if e != nil {
		return e
	}
	bad := errors.New("management_not_ready")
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

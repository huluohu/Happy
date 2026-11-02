package core

import (
	"crypto/x509"
	"errors"
	"net"
	"time"
)

// Process-memory observations only: no URLs, headers, identities or raw errors.
// An upstream response is not proof of application health. Counters reset with
// the listener; no traffic and stopped have separate presentation semantics.
type HTTPDiagnostic struct {
	BackendPool *BackendPoolView      `json:"backendPool,omitempty"`
	BackendDNS  *BackendDNSDiagnostic `json:"backendDNS,omitempty"`
	Requests    uint64                `json:"requests"`
	Responses   uint64                `json:"responses"`
	Rejected    uint64                `json:"rejected"`
	Failures    uint64                `json:"failures"`
	Code        string                `json:"code"`
	Status      int                   `json:"status,omitempty"`
	At          time.Time             `json:"at,omitzero"`
}

func increment(n *uint64) {
	if *n != ^uint64(0) {
		*n++
	}
}
func (f *forward) httpRequest() { f.mu.Lock(); defer f.mu.Unlock(); increment(&f.httpStats.Requests) }
func (f *forward) httpObservation(code string, status int, rejected, failed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rejected {
		increment(&f.httpStats.Rejected)
	} else if failed {
		increment(&f.httpStats.Failures)
	} else {
		increment(&f.httpStats.Responses)
	}
	f.httpStats.Code = code
	f.httpStats.Status = status
	f.httpStats.At = time.Now().UTC()
}
func (f *forward) httpDiagnostics() HTTPDiagnostic {
	f.mu.Lock()
	d := f.httpStats
	f.mu.Unlock()
	if f.backendPool != nil {
		d.BackendPool = f.backendPool.diagnostic()
	}
	if f.backendDNS != nil {
		d.BackendDNS = f.backendDNS.diagnostic()
	}
	if d.Code == "" {
		d.Code = "no_traffic"
	}
	return d
}
func proxyErrorCode(err error) string {
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) {
		return "upstream_tls_failed"
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "upstream_timeout"
	}
	return "upstream_unavailable"
}

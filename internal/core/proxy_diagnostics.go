package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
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
	f.httpDiagnosticTransfer = nil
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
	var record tls.RecordHeaderError
	if errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) ||
		errors.As(err, &record) || errors.Is(err, http.ErrSchemeMismatch) {
		return "upstream_tls_failed"
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "upstream_timeout"
	}
	return "upstream_unavailable"
}

// This small token does not retain a completed lease or its socket. All fields
// are guarded by owner.mu, together with the latest diagnostic attribution.
type httpTransferDiagnostic struct {
	owner                       *forward
	responded, terminal, failed bool
	status                      int
}
type httpTransferDiagnosticKey struct{}

func httpTransferDiagnosticFromContext(ctx context.Context) *httpTransferDiagnostic {
	d, _ := ctx.Value(httpTransferDiagnosticKey{}).(*httpTransferDiagnostic)
	return d
}

func (f *forward) observeHTTPTransfer(r *http.Request, l *httpTransferLease) *http.Request {
	d := &httpTransferDiagnostic{owner: f}
	f.mu.Lock()
	f.httpDiagnosticTransfer = d
	f.mu.Unlock()
	go func() {
		if event, ok := <-l.Completion(); ok && event.Lease == l {
			d.complete(event.Code)
		}
	}()
	return r.WithContext(context.WithValue(r.Context(), httpTransferDiagnosticKey{}, d))
}

func (d *httpTransferDiagnostic) response(code string, status int) {
	f := d.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	if d.responded {
		return
	}
	d.responded, d.status = true, status
	increment(&f.httpStats.Responses)
	if d.failed {
		return
	}
	f.httpDiagnosticTransfer = d
	f.httpStats.Code, f.httpStats.Status, f.httpStats.At = code, status, time.Now().UTC()
}

func (d *httpTransferDiagnostic) errorStatus(status int) {
	f := d.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	// A later failure must preserve the meaning of already observed headers.
	if !d.responded {
		d.status = status
	}
}

func (d *httpTransferDiagnostic) complete(code string) {
	f := d.owner
	f.mu.Lock()
	defer f.mu.Unlock()
	if d.terminal {
		return
	}
	d.terminal = true
	if code == "" {
		return
	} // Idle is reusable cleanup, not receipt proof.
	neutral := code == "http_transfer_completion_unverified"
	if !neutral {
		// Runtime fallback reasons are internal, not additional API/UI codes. They
		// identify a known unavailable transfer without blaming an upstream cause.
		if code == "http_transfer_aborted" || code == "http_transfer_request_canceled" {
			code = "http_transfer_unavailable"
		}
		d.failed = true
		increment(&f.httpStats.Failures)
	}
	// Late completions still count their own one failure, but cannot displace a
	// newer request's snapshot, even if it belongs to a different connection.
	if f.httpDiagnosticTransfer != d {
		return
	}
	status := d.status
	if status == 0 && !neutral {
		status = http.StatusBadGateway
	}
	f.httpStats.Code, f.httpStats.Status, f.httpStats.At = code, status, time.Now().UTC()
}

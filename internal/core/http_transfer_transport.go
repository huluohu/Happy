package core

import (
	"context"
	"net"
	"net/http"
	"time"
)

// The dial authority is the existing single/member dialer, including its DNS
// literal pins. This owner only tightens its budget; it never resolves a name.
func newHTTPTransferTransport(s Spec, dial func(context.Context, string, string) (net.Conn, error), maxConns int) (*http.Transport, error) {
	if s.HTTPTransfer == nil || dial == nil || maxConns <= 0 {
		return nil, fail("http_transfer_unavailable")
	}
	if err := validateHTTPTransfer(s); err != nil {
		return nil, err
	}
	config, err := upstreamTLSConfig(s)
	if err != nil {
		return nil, err
	}
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	return &http.Transport{
		Proxy: nil, TLSClientConfig: config, Protocols: protocols,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			return dial(ctx, network, address)
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: time.Duration(s.HTTPTransfer.ResponseHeaderSeconds) * time.Second,
		DisableKeepAlives:     true, MaxConnsPerHost: maxConns, MaxResponseHeaderBytes: 32 << 10,
	}, nil
}

type httpTransferRoundTripper struct {
	business http.RoundTripper
	transfer *http.Transport
}

func (t httpTransferRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if httpTransferLeaseFromContext(r.Context()) == nil {
		return t.business.RoundTrip(r)
	}
	if t.transfer == nil {
		return nil, fail("http_transfer_unavailable")
	}
	// A fresh HTTP/1 socket (not just GetBody removal) rules out Transport's
	// reused-connection replay path for GET and Idempotency-Key as well as POST.
	r.GetBody = nil
	return t.transfer.RoundTrip(r)
}

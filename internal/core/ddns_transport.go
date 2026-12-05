package core

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"time"
)

type ddnsRecords struct {
	Domain string `json:"domain"`
	IPv4   string `json:"ipv4"`
	IPv6   string `json:"ipv6"`
	TTL    int    `json:"ttl"`
}
type ddnsReceipt struct {
	JobID  string `json:"jobId"`
	Digest string `json:"digest"`
	Status string `json:"status"`
}

func recordsFor(c DDNSConfig) ddnsRecords { return ddnsRecords{c.Domain, c.IPv4, c.IPv6, c.TTL} }

// An independent provider may spell the same AAAA address differently. Reuse
// the configured record's IPv6 rules; no other field or receipt is normalized.
func ddnsReadbackMatches(actual ddnsRecords, configured DDNSConfig) bool {
	expected := recordsFor(configured)
	if actual.IPv6 != expected.IPv6 && actual.IPv6 != "" && expected.IPv6 != "" {
		sample := configured
		sample.IPv6 = actual.IPv6
		canonical, err := canonicalDDNS(sample)
		if err != nil {
			return false
		}
		actual.IPv6 = canonical.IPv6
	}
	return actual == expected
}

type ddnsWire struct {
	client    *http.Client
	base      string
	transport *http.Transport
}

func newDDNSWire(c DDNSConfig) *ddnsWire {
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext, DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 700 * time.Millisecond, MaxResponseHeaderBytes: 4096}
	return &ddnsWire{client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, base: "http://" + c.Endpoint + "/happy-ddns-fixture/v1", transport: transport}
}
func (w *ddnsWire) request(ctx context.Context, method, path string, input any, key string, out any) error {
	var data []byte
	var e error
	if input != nil {
		data, e = json.Marshal(input)
		if e != nil {
			return fail("ddns_fixture_unavailable")
		}
	}
	req, e := http.NewRequestWithContext(ctx, method, w.base+path, bytes.NewReader(data))
	if e != nil {
		return fail("ddns_fixture_unavailable")
	}
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	response, e := w.client.Do(req)
	if e != nil {
		return fail("ddns_fixture_unavailable")
	}
	defer response.Body.Close()
	media, _, e := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || response.StatusCode != 200 || response.Header.Get("Content-Encoding") != "" {
		return fail("ddns_fixture_unavailable")
	}
	body, e := io.ReadAll(io.LimitReader(response.Body, 8193))
	if e != nil || len(body) > 8192 {
		return fail("ddns_fixture_unavailable")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return fail("ddns_fixture_unavailable")
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return fail("ddns_fixture_unavailable")
	}
	return nil
}
func (w *ddnsWire) hello(ctx context.Context) bool {
	var v struct {
		Protocol string `json:"protocol"`
	}
	return w.request(ctx, "GET", "/hello", nil, "", &v) == nil && v.Protocol == "happy-ddns-fixture-v1"
}
func (w *ddnsWire) verify(ctx context.Context, c DDNSConfig, j Job) (string, string) {
	var receipt ddnsReceipt
	if w.request(ctx, "GET", "/receipts/"+url.PathEscape(j.ID), nil, "", &receipt) != nil || receipt.JobID != j.ID || receipt.Digest != j.Digest {
		return "unknown", "ddns_receipt_unknown"
	}
	if receipt.Status == "rejected" {
		return "failed", "ddns_fixture_rejected"
	}
	if receipt.Status != "applied" {
		return "unknown", "ddns_receipt_unknown"
	}
	var actual ddnsRecords
	if w.request(ctx, "GET", "/records/"+url.PathEscape(c.Domain), nil, "", &actual) != nil || !ddnsReadbackMatches(actual, c) {
		return "unknown", "ddns_receipt_unknown"
	}
	return "succeeded", ""
}
func runDDNSFixture(c DDNSConfig, j Job) (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	w := newDDNSWire(c)
	defer w.transport.CloseIdleConnections()
	if !w.hello(ctx) {
		return "failed", "ddns_fixture_unavailable"
	}
	input := struct {
		JobID   string      `json:"jobId"`
		Digest  string      `json:"digest"`
		Records ddnsRecords `json:"records"`
	}{j.ID, j.Digest, recordsFor(c)}
	var ignored ddnsReceipt
	// After dispatch every transport/protocol failure is ambiguous. Never retry POST.
	_ = w.request(ctx, "POST", "/apply", input, j.ID, &ignored)
	return w.verify(ctx, c, j)
}

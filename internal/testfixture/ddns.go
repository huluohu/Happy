// Package testfixture implements a synthetic provider for isolated tests only.
// It neither resolves names nor talks to a real DNS API; cmd/happy never imports it.
package testfixture

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
)

type DDNSRecords struct {
	Domain string `json:"domain"`
	IPv4   string `json:"ipv4"`
	IPv6   string `json:"ipv6"`
	TTL    int    `json:"ttl"`
}
type ddnsApply struct {
	JobID   string      `json:"jobId"`
	Digest  string      `json:"digest"`
	Records DDNSRecords `json:"records"`
}
type ddnsReceipt struct {
	JobID  string `json:"jobId"`
	Digest string `json:"digest"`
	Status string `json:"status"`
}
type DDNSProvider struct {
	mu                  sync.Mutex
	fault               string
	calls, posts, reads int64
	receipts            map[string]ddnsReceipt
	records             map[string]DDNSRecords
}

func NewDDNSProvider() *DDNSProvider {
	return &DDNSProvider{receipts: map[string]ddnsReceipt{}, records: map[string]DDNSRecords{}}
}
func (p *DDNSProvider) Fault(f string)   { p.mu.Lock(); defer p.mu.Unlock(); p.fault = f }
func (p *DDNSProvider) Calls() int64     { p.mu.Lock(); defer p.mu.Unlock(); return p.calls }
func (p *DDNSProvider) Posts() int64     { p.mu.Lock(); defer p.mu.Unlock(); return p.posts }
func (p *DDNSProvider) Readbacks() int64 { p.mu.Lock(); defer p.mu.Unlock(); return p.reads }
func (p *DDNSProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	w.Header().Set("Content-Type", "application/json")
	const prefix = "/happy-ddns-fixture/v1/"
	reply := func(v any) { json.NewEncoder(w).Encode(v) }
	switch {
	case r.Method == "GET" && r.URL.Path == prefix+"hello":
		protocol := "happy-ddns-fixture-v1"
		if p.fault == "hello" {
			protocol = "PRIVATE-SENTINEL"
		}
		reply(map[string]string{"protocol": protocol})
	case r.Method == "POST" && r.URL.Path == prefix+"apply":
		p.posts++
		var v ddnsApply
		d := json.NewDecoder(io.LimitReader(r.Body, 4097))
		d.DisallowUnknownFields()
		if d.Decode(&v) != nil || v.JobID == "" || v.Digest == "" || r.Header.Get("Idempotency-Key") != v.JobID {
			http.Error(w, "invalid fixture input", 400)
			return
		}
		if len(p.receipts) >= 512 {
			http.Error(w, "fixture full", 429)
			return
		}
		if old, ok := p.receipts[v.JobID]; ok {
			if old.Digest != v.Digest {
				http.Error(w, "conflict", 409)
				return
			}
			reply(old)
			return
		}
		status := "applied"
		if p.fault == "reject" {
			status = "rejected"
		} else {
			p.records[v.Records.Domain] = v.Records
		}
		receipt := ddnsReceipt{v.JobID, v.Digest, status}
		p.receipts[v.JobID] = receipt
		if p.fault == "lost" {
			if h, ok := w.(http.Hijacker); ok {
				conn, _, e := h.Hijack()
				if e == nil {
					conn.Close()
					return
				}
			}
			http.Error(w, "lost", 503)
			return
		}
		reply(receipt)
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, prefix+"receipts/"):
		if p.fault == "lost" {
			http.Error(w, "PRIVATE-SENTINEL", 503)
			return
		}
		if p.fault == "oversize" {
			w.Write([]byte(strings.Repeat("PRIVATE-SENTINEL", 1024)))
			return
		}
		if p.fault == "redirect" {
			w.Header().Set("Location", "http://example.invalid/PRIVATE-SENTINEL")
			w.WriteHeader(302)
			return
		}
		receipt, ok := p.receipts[strings.TrimPrefix(r.URL.Path, prefix+"receipts/")]
		if !ok {
			w.WriteHeader(404)
			reply(ddnsReceipt{Status: "missing"})
			return
		}
		if p.fault == "wrong-receipt" {
			receipt.Digest = "wrong"
		}
		reply(receipt)
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, prefix+"records/"):
		p.reads++
		records, ok := p.records[strings.TrimPrefix(r.URL.Path, prefix+"records/")]
		if !ok {
			w.WriteHeader(404)
			reply(map[string]string{"status": "missing"})
			return
		}
		if p.fault == "wrong-records" {
			records.IPv4 = "192.0.2.254"
		}
		reply(records)
	default:
		w.WriteHeader(404)
		reply(map[string]string{"status": "missing"})
	}
}

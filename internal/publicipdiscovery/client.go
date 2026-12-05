// Package publicipdiscovery supplies explicitly invoked, credential-free,
// fixed-origin address observations. It grants no permission to update DNS.
package publicipdiscovery

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/jsonbound"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
	"unicode/utf8"
)

type Family string

const (
	IPv4 Family = "ipv4"
	IPv6 Family = "ipv6"
)

var ErrInvalid = errors.New("discovery_invalid")
var ErrUnavailable = errors.New("discovery_unavailable")

type Observation struct {
	Family  Family
	Address string
}
type Client struct{ state *clientState }
type clientState struct {
	mu     sync.Mutex
	http   *http.Client
	closed bool
	life   context.Context
	cancel context.CancelFunc
	active sync.WaitGroup
	done   chan struct{}
}

func New() *Client {
	life, cancel := context.WithCancel(context.Background())
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}, MaxResponseHeaderBytes: 4096, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second, DialContext: fixedDial}
	return &Client{state: &clientState{http: &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrUnavailable }}, life: life, cancel: cancel, done: make(chan struct{})}}
}
func fixedDial(ctx context.Context, network, address string) (net.Conn, error) {
	return dialFixedWith(ctx, network, address, net.DefaultResolver.LookupNetIP, (&net.Dialer{}).DialContext)
}

func (c *Client) Read(ctx context.Context, f Family) (Observation, error) {
	if ctx == nil || (f != IPv4 && f != IPv6) {
		return Observation{}, ErrInvalid
	}
	if c == nil || c.state == nil || ctx.Err() != nil {
		return Observation{}, ErrUnavailable
	}
	s := c.state
	s.mu.Lock()
	if s.closed || ctx.Err() != nil {
		s.mu.Unlock()
		return Observation{}, ErrUnavailable
	}
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	op, cancel := context.WithDeadline(s.life, deadline)
	stop := context.AfterFunc(ctx, cancel)
	if ctx.Err() != nil {
		cancel()
	}
	s.active.Add(1)
	s.mu.Unlock()
	defer s.active.Done()
	defer cancel()
	defer stop()
	host := "api.ipify.org"
	if f == IPv6 {
		host = "api6.ipify.org"
	}
	req, e := http.NewRequestWithContext(op, "GET", "https://"+host+"/?format=json", nil)
	if e != nil {
		return Observation{}, ErrUnavailable
	}
	req.Close = true
	req.Header.Set("Accept", "application/json")
	res, e := s.http.Do(req)
	if e != nil {
		return Observation{}, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) > 1 || (res.Header.Get("Content-Encoding") != "" && res.Header.Get("Content-Encoding") != "identity") {
		return Observation{}, ErrUnavailable
	}
	media, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || res.ContentLength > 1024 {
		return Observation{}, ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 1025))
	if e != nil || len(raw) > 1024 || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return Observation{}, ErrUnavailable
	}
	value, ok := decodeIP(raw)
	if !ok || !ValidateAddress(f, value) {
		return Observation{}, ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || op.Err() != nil || ctx.Err() != nil {
		return Observation{}, ErrUnavailable
	}
	return Observation{Family: f, Address: value}, nil
}
func decodeIP(raw []byte) (string, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return "", false
	}
	token, e = d.Token()
	if e != nil || token != "ip" {
		return "", false
	}
	var value string
	if d.Decode(&value) != nil || d.More() {
		return "", false
	}
	token, e = d.Token()
	if e != nil || token != json.Delim('}') {
		return "", false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return "", false
	}
	return value, true
}
func (c *Client) Close() {
	if c == nil || c.state == nil {
		return
	}
	s := c.state
	s.mu.Lock()
	if s.closed {
		done := s.done
		s.mu.Unlock()
		<-done
		return
	}
	s.closed = true
	s.cancel()
	s.mu.Unlock()
	s.active.Wait()
	s.http.CloseIdleConnections()
	close(s.done)
}

func dialFixedWith(ctx context.Context, network, address string, lookup func(context.Context, string, string) ([]netip.Addr, error), dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}

	host, port, e := net.SplitHostPort(address)
	if e != nil || port != "443" || network != "tcp" {
		return nil, ErrUnavailable
	}
	f, ipnet := "", ""
	switch host {
	case "api.ipify.org":
		f, ipnet = "ipv4", "ip4"
	case "api6.ipify.org":
		f, ipnet = "ipv6", "ip6"
	default:
		return nil, ErrUnavailable
	}
	ips, e := lookup(ctx, ipnet, host)
	if e != nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ErrUnavailable
		}
		if !ValidateAddress(Family(f), ip.String()) {
			continue
		}
		conn, e := dial(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
		if ctx.Err() != nil {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, ErrUnavailable
		}
		if e == nil && conn != nil {
			return conn, nil
		}
		if conn != nil {
			_ = conn.Close()
		}
	}
	return nil, ErrUnavailable
}

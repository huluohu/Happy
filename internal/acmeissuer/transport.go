package acmeissuer

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type guardedTransport struct {
	gate                           EffectGate
	intent                         Intent
	wire                           *fixedWire
	uncertain                      atomic.Bool
	dns01, dnsPair                 bool
	dnsPairAllowed                 map[string]bool
	dnsDispatched                  map[string]bool
	recorded                       *recordedOperation
	base                           *http.Transport
	origin, prefix                 string
	ctx                            context.Context
	check                          func() error
	max                            int
	mu                             sync.Mutex
	requests                       int
	sent                           atomic.Bool
	roles                          map[string]string
	names, authURLs                []string
	orderURL, finalizeURL, certURL string
	authNames, tokens              map[string]string
	finalized                      bool
}

func (g *guardedTransport) inOrigin(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Scheme+"://"+u.Host == g.origin && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.RawPath == "" && strings.HasPrefix(u.Path, g.prefix) && !strings.Contains(u.Path, "..") && !strings.Contains(u.Path, "//")
}
func (g *guardedTransport) allowed(raw string) bool { return g.inOrigin(raw) && g.roles[raw] != "" }
func (g *guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	g.mu.Lock()
	g.requests++
	n := g.requests
	g.mu.Unlock()
	if n > g.max || !g.allowed(r.URL.String()) || g.ctx.Err() != nil || g.check() != nil || r.Method != "GET" && r.Method != "HEAD" && r.Method != "POST" {
		return nil, ErrDenied
	}
	role := g.roles[r.URL.String()]
	if (role == "directory" && r.Method != "GET") || (role == "nonce" && r.Method != "HEAD") || (role != "directory" && role != "nonce" && r.Method != "POST") {
		return nil, ErrDenied
	}
	if role == "finalize" {
		if g.finalized {
			return nil, ErrDenied
		}
		g.finalized = true
	}
	if g.recorded != nil {
		if e := g.recorded.before(g.ctx, role); e != nil {
			if errors.Is(e, ErrUnknown) {
				g.uncertain.Store(true)
			}
			return nil, e
		}
	}
	if g.ctx.Err() != nil || g.check() != nil {
		return nil, ErrDenied
	}
	if g.wire != nil && g.wire.validate(r, role) != nil {
		return nil, ErrDenied
	}
	lease, e := acquireEffect(r.Context(), g.gate, Effect{Kind: EffectDispatch, Intent: g.intent, Role: role, Method: r.Method, URL: r.URL.String()})
	if e != nil {
		return nil, e
	}
	if lease != nil {
		defer lease.Release()
		r = r.Clone(lease.Context())
	}
	// Acquiring a lease is an external boundary, not a substitute for the
	// independent issuer authority. Recheck immediately before wire dispatch.
	if g.ctx.Err() != nil || r.Context().Err() != nil || g.check() != nil {
		return nil, ErrDenied
	}
	if g.dns01 && (role == "account-create" || role == "order-create" || role == "challenge") {
		if g.dnsDispatched == nil {
			g.dnsDispatched = make(map[string]bool)
		}
		key := role
		if role == "challenge" && g.dnsPair {
			if !g.dnsPairAllowed[r.URL.String()] {
				return nil, ErrDenied
			}
			key = r.URL.String()
		}
		if g.dnsDispatched[key] {
			return nil, ErrDenied
		}
		g.dnsDispatched[key] = true
	}
	if r.Method == "POST" {
		g.sent.Store(true)
	}
	res, e := g.base.RoundTrip(r)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return nil, ErrDenied
	}
	if location := res.Header.Get("Location"); location != "" && !g.inOrigin(location) {
		return nil, ErrDenied
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if e != nil || len(raw) > 1<<20 || g.ctx.Err() != nil || g.check() != nil {
		return nil, ErrDenied
	}
	res.Request = r
	if g.observe(role, res, raw) != nil {
		return nil, ErrDenied
	}
	if g.wire != nil && g.wire.observe(role, res) != nil {
		return nil, ErrDenied
	}
	if g.recorded != nil {
		if e := g.recorded.observed(g.ctx, role, g, res); e != nil {
			if errors.Is(e, ErrUnknown) {
				g.uncertain.Store(true)
			}
			return nil, e
		}
	}
	if g.check() != nil {
		return nil, ErrDenied
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}
func (c *Controller) transport(ctx context.Context, check func() error, names []string) *guardedTransport {
	u := c.directory
	d := net.Dialer{Timeout: 2 * time.Second}
	base := &http.Transport{Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.o.TransportRoots, ServerName: u.Hostname()}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != u.Host {
			return nil, ErrDenied
		}
		return d.DialContext(ctx, "tcp", c.o.Address)
	}}
	return &guardedTransport{base: base, origin: u.Scheme + "://" + u.Host, prefix: strings.TrimSuffix(u.Path, "directory"), ctx: ctx, check: check, max: c.o.MaxRequests, roles: map[string]string{c.o.DirectoryURL: "directory"}, names: append([]string(nil), names...), authNames: map[string]string{}, tokens: map[string]string{}}
}

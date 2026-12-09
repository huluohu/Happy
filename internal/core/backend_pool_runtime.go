package core

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

type BackendHealthView struct {
	Target     string                `json:"target"`
	Code       string                `json:"code"`
	Status     int                   `json:"status,omitempty"`
	CheckedAt  time.Time             `json:"checkedAt,omitzero"`
	ExpiresAt  time.Time             `json:"expiresAt,omitzero"`
	BackendDNS *BackendDNSDiagnostic `json:"backendDNS,omitempty"`
}
type BackendPoolView struct {
	Mode     string              `json:"mode"`
	Selected int                 `json:"selected,omitempty"`
	Code     string              `json:"code"`
	Members  []BackendHealthView `json:"members"`
}
type backendPoolMember struct {
	spec             Spec
	dns              *backendDNSRuntime
	transport, probe *http.Transport
	transfer         *http.Transport
	view             atomic.Pointer[BackendHealthView]
}
type backendPoolRuntime struct {
	policy         BackendPoolPolicy
	members        []*backendPoolMember
	owner          *forward
	ctx            context.Context
	cancel         context.CancelFunc
	once           sync.Once
	done           chan struct{}
	revoked        atomic.Bool
	mu             sync.Mutex
	next, selected int
}

func newBackendPoolRuntime(s Spec, f *forward) (*backendPoolRuntime, error) {
	if e := validateBackendPool(s); e != nil {
		return nil, e
	}
	if s.BackendPool == nil {
		return nil, fail("backend_pool_invalid")
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &backendPoolRuntime{policy: *copyBackendPool(s.BackendPool), owner: f, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	for _, v := range backendSpecs(s) {
		config, e := upstreamTLSConfig(v)
		if e != nil {
			r.close()
			return nil, e
		}
		m := &backendPoolMember{spec: copySpec(v)}
		if v.BackendDNS != nil {
			m.dns = newBackendDNSRuntime(v, func() { r.revoke(m.dns.diagnostic()) })
		}
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != m.spec.Target {
				return nil, fail("backend_dns_address_denied")
			}
			if m.dns != nil {
				return m.dns.dial(ctx, network, address)
			}
			a, _, ok := parseBackendEndpoint(address)
			if !ok {
				return nil, fail("backend_pool_invalid")
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, backendTCPNetwork(a), address)
		}
		makeTransport := func() *http.Transport {
			return &http.Transport{Proxy: nil, TLSClientConfig: config, DialContext: dial, TLSHandshakeTimeout: time.Second, ResponseHeaderTimeout: 5 * time.Second, DisableKeepAlives: true, MaxConnsPerHost: 16, MaxResponseHeaderBytes: 32 << 10}
		}
		m.transport = makeTransport()
		m.probe = makeTransport()
		m.probe.MaxConnsPerHost = 1
		m.probe.ResponseHeaderTimeout = time.Duration(r.policy.TimeoutMillis) * time.Millisecond
		if v.HTTPTransfer != nil {
			m.transfer, e = newHTTPTransferTransport(v, dial, 16)
			if e != nil {
				if m.dns != nil {
					m.dns.close()
				}
				r.close()
				return nil, e
			}
		}
		m.view.Store(&BackendHealthView{Target: v.Target, Code: "pending"})
		r.members = append(r.members, m)
	}
	return r, nil
}
func healthAvailable(v *BackendHealthView, now time.Time) bool {
	return v != nil && v.Code == "healthy" && now.Before(v.ExpiresAt)
}
func (r *backendPoolRuntime) choose(now time.Time) (*backendPoolMember, error) {
	if r.revoked.Load() {
		return nil, fail("backend_dns_requires_stop")
	}
	if r.ctx.Err() != nil {
		return nil, fail("backend_pool_stopped")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	start := 0
	if r.policy.Mode == "round-robin" {
		start = r.next
	}
	count := len(r.members)
	if r.policy.Mode == "primary" {
		count = 1
	}
	for offset := 0; offset < count; offset++ {
		index := (start + offset) % len(r.members)
		m := r.members[index]
		if healthAvailable(m.view.Load(), now) {
			r.next = (index + 1) % len(r.members)
			r.selected = index + 1
			return m, nil
		}
	}
	r.selected = 0
	return nil, fail("backend_pool_unavailable")
}
func (r *backendPoolRuntime) guardDNS(ctx context.Context) error {
	for _, m := range r.members {
		if m.dns != nil {
			if e := m.dns.ensure(ctx); e != nil {
				return e
			}
		}
	}
	if r.ctx.Err() != nil {
		return fail("backend_pool_stopped")
	}
	return nil
}
func (r *backendPoolRuntime) RoundTrip(request *http.Request) (*http.Response, error) {
	if e := r.guardDNS(request.Context()); e != nil {
		return nil, e
	}
	m, e := r.choose(time.Now())
	if e != nil {
		return nil, e
	}
	if m.dns != nil {
		if e = m.dns.ensure(request.Context()); e != nil {
			return nil, e
		}
	}
	if r.ctx.Err() != nil {
		return nil, fail("backend_pool_stopped")
	}
	out := request.Clone(request.Context())
	u := *out.URL
	out.URL = &u
	out.URL.Host = m.spec.Target
	out.URL.Scheme = upstreamScheme(m.spec)
	if !m.spec.HTTPPreserveHost {
		out.Host = ""
	}
	// Each transport always dials a new connection. It cannot use net/http's
	// reused-connection retry path, even for GET or Idempotency-Key requests.
	out.GetBody = nil
	if httpTransferLeaseFromContext(out.Context()) != nil {
		if m.transfer == nil {
			return nil, fail("http_transfer_unavailable")
		}
		return m.transfer.RoundTrip(out)
	}
	return m.transport.RoundTrip(out)
}
func (r *backendPoolRuntime) revoke(d *BackendDNSDiagnostic) {
	if !r.revoked.CompareAndSwap(false, true) {
		return
	}
	if r.owner.backendDNSFence != nil {
		r.owner.backendDNSFence.block(d)
	}
	r.cancel()
	for _, m := range r.members {
		if m.dns != nil {
			m.dns.cancel()
		}
		if m.transfer != nil {
			m.transfer.CloseIdleConnections()
		}
		m.transport.CloseIdleConnections()
		m.probe.CloseIdleConnections()
	}
	r.owner.invalidateHTTPRequests()
}
func (r *backendPoolRuntime) probeMember(m *backendPoolMember) {
	ctx, cancel := context.WithTimeout(r.ctx, time.Duration(r.policy.TimeoutMillis)*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, (&url.URL{Scheme: upstreamScheme(m.spec), Host: m.spec.Target, Path: r.policy.HealthPath}).String(), nil)
	var response *http.Response
	e := r.guardDNS(ctx)
	if e == nil {
		response, e = m.probe.RoundTrip(req)
	}
	status := 0
	code := "unhealthy"
	if response != nil {
		status = response.StatusCode
		response.Body.Close()
	}
	if e == nil && status == http.StatusOK {
		code = "healthy"
	}
	if r.ctx.Err() != nil {
		return
	}
	now := time.Now().UTC()
	m.view.Store(&BackendHealthView{Target: m.spec.Target, Code: code, Status: status, CheckedAt: now, ExpiresAt: now.Add(time.Duration(2*r.policy.IntervalSeconds)*time.Second + time.Duration(4*r.policy.TimeoutMillis)*time.Millisecond)})
}
func (r *backendPoolRuntime) start() {
	r.once.Do(func() {
		for _, m := range r.members {
			if m.dns != nil {
				m.dns.start()
			}
		}
		go func() {
			defer close(r.done)
			for r.ctx.Err() == nil {
				// The reviewed pool has at most four members. Each has its own
				// probe timeout; a stalled member must not mask a healthy peer.
				// Join the round before scheduling another or closing the pool.
				var round sync.WaitGroup
				for _, m := range r.members {
					round.Go(func() { r.probeMember(m) })
				}
				round.Wait()
				if r.ctx.Err() != nil {
					return
				}
				timer := time.NewTimer(time.Duration(r.policy.IntervalSeconds) * time.Second)
				select {
				case <-r.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}()
	})
}
func (r *backendPoolRuntime) close() {
	r.cancel()
	for _, m := range r.members {
		if m.dns != nil {
			m.dns.cancel()
		}
	}
	r.once.Do(func() { close(r.done) })
	<-r.done
	for _, m := range r.members {
		if m.dns != nil {
			d := m.dns.diagnostic()
			if r.owner.backendDNSFence != nil && d.Code != "backend_dns_checked" && d.Code != "backend_dns_pending" {
				r.owner.backendDNSFence.block(d)
			}
			m.dns.close()
		}
		if m.transfer != nil {
			m.transfer.CloseIdleConnections()
		}
		m.transport.CloseIdleConnections()
		m.probe.CloseIdleConnections()
	}
}
func (r *backendPoolRuntime) diagnostic() *BackendPoolView {
	r.mu.Lock()
	selected := r.selected
	r.mu.Unlock()
	d := &BackendPoolView{Mode: r.policy.Mode, Selected: selected, Code: "available", Members: []BackendHealthView{}}
	available := false
	now := time.Now()
	for i, m := range r.members {
		v := *m.view.Load()
		if v.Code == "healthy" && !now.Before(v.ExpiresAt) {
			v.Code = "stale"
		}
		if m.dns != nil {
			v.BackendDNS = m.dns.diagnostic()
		}
		eligible := v.Code == "healthy" && (r.policy.Mode != "primary" || i == 0)
		if eligible {
			available = true
		} else if d.Selected == i+1 {
			// Never report an unhealthy or stale member as the active selection.
			// Do not guess a replacement before a request actually selects one.
			d.Selected = 0
		}
		d.Members = append(d.Members, v)
	}
	if !available {
		d.Code = "unavailable"
		d.Selected = 0
	}
	if r.revoked.Load() {
		d.Code = "revoked"
		d.Selected = 0
	} else if r.ctx.Err() != nil {
		d.Code = "stopped"
		d.Selected = 0
	}
	return d
}

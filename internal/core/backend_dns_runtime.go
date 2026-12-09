package core

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type BackendDNSDiagnostic struct {
	Code        string                 `json:"code"`
	Observation *BackendDNSObservation `json:"observation,omitempty"`
}
type backendDNSRuntime struct {
	view        atomic.Pointer[BackendDNSDiagnostic]
	serial      chan struct{}
	spec        Spec
	ctx         context.Context
	cancel      context.CancelFunc
	once        sync.Once
	done        chan struct{}
	observation BackendDNSObservation
	blocked     string
	failure     func()
}

func newBackendDNSRuntime(s Spec, failure func()) *backendDNSRuntime {
	ctx, cancel := context.WithCancel(context.Background())
	return &backendDNSRuntime{serial: make(chan struct{}, 1), spec: copySpec(s), ctx: ctx, cancel: cancel, done: make(chan struct{}), failure: failure}
}
func (r *backendDNSRuntime) diagnostic() *BackendDNSDiagnostic {
	d := cloneBackendDNSDiagnostic(r.view.Load())
	if d == nil {
		return &BackendDNSDiagnostic{Code: "backend_dns_pending"}
	}
	if d.Code == "backend_dns_checked" && d.Observation != nil && !time.Now().Before(d.Observation.ExpiresAt) {
		d.Code = "backend_dns_expired"
	}
	return d
}
func (r *backendDNSRuntime) healthy() bool {
	if r.ctx.Err() != nil {
		return false
	}
	d := r.view.Load()
	return d == nil || d.Code == "backend_dns_pending" || d.Code == "backend_dns_checked" && d.Observation != nil && time.Now().Before(d.Observation.ExpiresAt)
}

// Called only while owning the verification gate; published snapshots are immutable and status
// reads never wait behind UDP I/O (Gateway state reads hold a global lock).
func (r *backendDNSRuntime) publish(code string) {
	d := &BackendDNSDiagnostic{Code: code}
	if !r.observation.CheckedAt.IsZero() {
		o := r.observation
		d.Observation = &o
	}
	r.view.Store(cloneBackendDNSDiagnostic(d))
}
func (r *backendDNSRuntime) ensure(ctx context.Context) error { return r.verify(ctx, false) }
func (r *backendDNSRuntime) verify(ctx context.Context, force bool) error {
	notify := false
	err := func() error {
		// Serialize refreshes, but do not trap a disconnected request behind
		// another caller's resolver I/O.
		select {
		case r.serial <- struct{}{}:
		default:
			select {
			case r.serial <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		defer func() { <-r.serial }()
		if r.blocked != "" {
			return fail(r.blocked)
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := r.ctx.Err(); e != nil {
			return e
		}
		now := time.Now()
		valid := !r.observation.CheckedAt.IsZero()
		block := func(code string) error {
			r.blocked = code
			r.publish(code)
			r.cancel()
			notify = true
			return fail(code)
		}
		if valid && !now.Before(r.observation.ExpiresAt) {
			return block("backend_dns_expired")
		}
		if valid && !force {
			return nil
		}
		queryCtx, cancel := context.WithCancel(r.ctx)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		if valid {
			var deadlineCancel context.CancelFunc
			queryCtx, deadlineCancel = context.WithDeadline(queryCtx, r.observation.ExpiresAt)
			defer deadlineCancel()
		}
		o, e := resolveBackendDNS(queryCtx, r.spec)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		if e != nil {
			code := "backend_dns_unavailable"
			if problem, ok := e.(*Error); ok {
				code = problem.Code
			}
			return block(code)
		}
		if valid && !time.Now().Before(r.observation.ExpiresAt) {
			return block("backend_dns_expired")
		}
		if !backendDNSObservationMatches(o, r.spec.BackendDNS) {
			return block("backend_dns_changed")
		}
		r.observation = o
		r.publish("backend_dns_checked")
		return nil
	}()
	if notify && r.failure != nil {
		r.failure()
	}
	return err
}
func (r *backendDNSRuntime) start() {
	r.once.Do(func() {
		go func() {
			defer close(r.done)
			if r.ensure(r.ctx) != nil {
				return
			}
			for {
				delay := time.Until(r.view.Load().Observation.ExpiresAt) / 2
				if delay < 10*time.Millisecond {
					delay = 10 * time.Millisecond
				}
				timer := time.NewTimer(delay)
				select {
				case <-r.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				if r.verify(r.ctx, true) != nil {
					return
				}
			}
		}()
	})
}
func (r *backendDNSRuntime) close() { r.cancel(); r.once.Do(func() { close(r.done) }); <-r.done }
func (r *backendDNSRuntime) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if address != r.spec.Target || network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fail("backend_dns_address_denied")
	}
	if e := r.ensure(ctx); e != nil {
		return nil, e
	}
	ip, port, ok := backendDNSTarget(r.spec)
	if !ok {
		return nil, fail("backend_dns_invalid")
	}
	if network != "tcp" && network != backendTCPNetwork(ip) {
		return nil, fail("backend_dns_address_denied")
	}
	target := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	dialCtx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	c, e := (&net.Dialer{Timeout: time.Second}).DialContext(dialCtx, backendTCPNetwork(ip), target)
	if e != nil {
		return nil, e
	}
	remote, e := netip.ParseAddrPort(c.RemoteAddr().String())
	if e != nil || remote.Addr() != ip || int(remote.Port()) != port {
		c.Close()
		return nil, fail("backend_dns_address_denied")
	}
	if e = r.ensure(ctx); e != nil {
		c.Close()
		return nil, e
	}
	return c, nil
}

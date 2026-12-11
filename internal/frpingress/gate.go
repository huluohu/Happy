// Package frpingress provides a fixed, opt-in two-route TLS passthrough
// switch. It does not listen or authenticate peers. The selected FRPS
// backend still owns the TLS and STCP authorization decisions.
package frpingress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sync"
	"time"
)

type Slot uint8

const (
	Primary Slot = iota
	Secondary
)

type Route struct {
	Host    string
	Backend netip.AddrPort
}

var hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ValidRouteHost matches an exact SNI identity, never a socket destination.
func ValidRouteHost(host string) bool {
	_, ipErr := netip.ParseAddr(host)
	return ipErr != nil && len(host) <= 253 && hostPattern.MatchString(host)
}

var ErrInvalidRoute = errors.New("frp_ingress_invalid_route")
var ErrDrainUnconfirmed = errors.New("frp_ingress_drain_unconfirmed")

const helloLimit = 32 << 10
const setupTimeout = 2 * time.Second
const drainTimeout = 3 * time.Second

type dialer func(context.Context, netip.AddrPort) (net.Conn, error)
type stream struct {
	front, back net.Conn
	cancel      context.CancelFunc
}
type state struct {
	route     Route
	withdrawn bool
	drained   chan struct{}
	active    map[*stream]struct{}
}
type Gate struct {
	mu     sync.Mutex
	states [2]state
	open   chan struct{}
	dial   dialer
}

// NewPair takes only the already-admin-reviewed names and internal endpoints.
// The ingress never looks up DNS or uses a destination taken from traffic.
func NewPair(primary, secondary Route) (*Gate, error) {
	d := net.Dialer{}
	return newPair(primary, secondary, func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", address.String())
	})
}
func newPair(a, b Route, d dialer) (*Gate, error) {
	valid := func(r Route) bool {
		return ValidRouteHost(r.Host) && r.Backend.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1}) && r.Backend.Port() >= 1024
	}
	if d == nil || !valid(a) || !valid(b) || a.Host == b.Host || a.Backend == b.Backend {
		return nil, ErrInvalidRoute
	}
	return &Gate{states: [2]state{{route: a, active: map[*stream]struct{}{}}, {route: b, active: map[*stream]struct{}{}}}, open: make(chan struct{}, 64), dial: d}, nil
}

type helloReader struct {
	net.Conn
	raw bytes.Buffer
}

func (h *helloReader) Read(p []byte) (int, error) {
	if h.raw.Len() >= helloLimit {
		return 0, io.EOF
	}
	n, err := h.Conn.Read(p[:min(len(p), helloLimit-h.raw.Len())])
	_, _ = h.raw.Write(p[:n])
	return n, err
}

// Suppress the internal parser's alert: the backend must receive untouched TLS.
func (h *helloReader) Write(p []byte) (int, error) { return len(p), nil }
func readHost(c net.Conn) (string, []byte) {
	r := &helloReader{Conn: c}
	var name string
	if c.SetReadDeadline(time.Now().Add(setupTimeout)) != nil {
		return "", nil
	}
	_ = tls.Server(r, &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name = h.ServerName
		return nil, io.EOF
	}}).Handshake()
	if c.SetReadDeadline(time.Time{}) != nil {
		return "", nil
	}
	return name, r.raw.Bytes()
}

// DrainReceipt attests only that this Gate fenced the slot and joined
// every stream assigned to it. No durability or worker/FRPS claim is made.
type DrainReceipt struct {
	Slot    Slot
	Drained bool
}

// Withdraw permanently fences this slot on the first call and waits for the
// admitted streams on it to finish. A timeout does not reopen the slot. An
// explicit later call can observe completion without rewriting authority.
func (g *Gate) Withdraw(ctx context.Context, which Slot) (DrainReceipt, error) {
	if which > Secondary {
		return DrainReceipt{}, ErrInvalidRoute
	}
	receipt := DrainReceipt{Slot: which}
	ctx, stopWait := context.WithTimeout(ctx, drainTimeout)
	defer stopWait()
	g.mu.Lock()
	s := &g.states[which]
	if !s.withdrawn {
		s.withdrawn = true
		s.drained = make(chan struct{})
		if len(s.active) == 0 {
			close(s.drained)
		} else {
			closing := make([]net.Conn, 0, 2*len(s.active))
			for c := range s.active {
				c.cancel()
				closing = append(closing, c.front)
				if c.back != nil {
					closing = append(closing, c.back)
				}
			}
			// Exactly one closer per withdrawn slot. The caller's wait remains
			// bounded even if a conn's close or an in-flight dial takes time.
			go func() {
				for _, c := range closing {
					_ = c.Close()
				}
			}()
		}
	}
	done := s.drained
	g.mu.Unlock()
	// Prefer completed proof when both cancellation and drain are observed.
	select {
	case <-done:
		receipt.Drained = true
		return receipt, nil
	default:
	}
	select {
	case <-done:
		receipt.Drained = true
		return receipt, nil
	case <-ctx.Done():
		select {
		case <-done:
			receipt.Drained = true
			return receipt, nil
		default:
		}
		return receipt, errors.Join(ErrDrainUnconfirmed, ctx.Err())
	}
}

// Serve takes an already-accepted connection and owns closing it. It never
// creates a listening socket. Routing does not replace backend mTLS.
func (g *Gate) Serve(parent context.Context, front net.Conn) {
	assigned := false
	defer func() {
		if !assigned {
			_ = front.Close()
		}
	}()
	select {
	case g.open <- struct{}{}:
		defer func() { <-g.open }()
	default:
		return
	}
	stop := context.AfterFunc(parent, func() { _ = front.Close() })
	defer stop()
	host, raw := readHost(front)
	g.mu.Lock()
	var owns *state
	for i := range g.states {
		s := &g.states[i]
		if host == s.route.Host && !s.withdrawn {
			owns = s
			break
		}
	}
	if owns == nil || parent.Err() != nil {
		g.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(parent, setupTimeout)
	c := &stream{front: front, cancel: cancel}
	owns.active[c] = struct{}{}
	assigned = true
	g.mu.Unlock()
	defer func() {
		cancel()
		_ = front.Close()
		g.mu.Lock()
		delete(owns.active, c)
		if owns.withdrawn && len(owns.active) == 0 {
			close(owns.drained)
		}
		g.mu.Unlock()
	}()
	back, err := g.dial(ctx, owns.route.Backend)
	if back == nil {
		return
	}
	defer back.Close()
	if err != nil {
		return
	}
	stopBack := context.AfterFunc(parent, func() { _ = back.Close() })
	defer stopBack()
	g.mu.Lock()
	if owns.withdrawn || ctx.Err() != nil {
		g.mu.Unlock()
		return
	}
	c.back = back
	g.mu.Unlock()
	cancel() // setup deadline must not terminate the long-lived stream
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		_, _ = io.Copy(back, io.MultiReader(bytes.NewReader(raw), front))
		_ = back.Close()
	}()
	_, _ = io.Copy(front, back)
	_ = front.Close()
	<-requestDone
}

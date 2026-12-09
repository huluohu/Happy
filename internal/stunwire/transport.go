package stunwire

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

type Config struct {
	Server              string
	TimeoutMS, Attempts int
}
type Observation struct {
	Mapped      netip.AddrPort
	Local       netip.AddrPort
	Fingerprint bool
	Attempts    int
	ElapsedMS   int64
}
type SendGuard func(func() error) error

// Keep the existing public diagnostic, with an internal distinction for
// periodic sampling. A rejected datagram does not invalidate the UDP socket.
var errUDPReadRefused = errors.New("stun_unavailable")

func Endpoint(server string) (netip.AddrPort, error) {
	a, e := netip.ParseAddrPort(server)
	if e != nil || a.String() != server || a.Port() < 1024 || a.Addr() != netip.MustParseAddr("127.0.0.1") && a.Addr() != netip.IPv6Loopback() {
		return netip.AddrPort{}, problem("stun_invalid")
	}
	return a, nil
}
func contextError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return problem("stun_cancelled")
	}
	return problem("stun_timeout")
}
func guardedSendError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return contextError(ctx)
	}
	if errors.Is(err, context.Canceled) {
		return problem("stun_cancelled")
	}
	if err.Error() == "stun_cancelled" || err.Error() == "stun_config_changed" {
		return err
	}
	return problem("stun_unavailable")
}
func Probe(parent context.Context, config Config, guard SendGuard) (Observation, error) {
	var out Observation
	endpoint, e := Endpoint(config.Server)
	if e != nil || parent == nil || config.TimeoutMS < 500 || config.TimeoutMS > 3000 || config.Attempts < 1 || config.Attempts > 3 {
		return out, problem("stun_invalid")
	}
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	if endpoint.Addr().Is6() {
		local = &net.UDPAddr{IP: net.IPv6loopback}
	}
	return probeUDP(parent, endpoint, local, config.TimeoutMS, config.Attempts, guard)
}

func probeUDP(parent context.Context, endpoint netip.AddrPort, local *net.UDPAddr, timeoutMS, attempts int, guard SendGuard) (Observation, error) {
	var out Observation
	if parent.Err() != nil {
		return out, contextError(parent)
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	c, e := dialUDP(endpoint, local)
	if e != nil {
		return out, e
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	return exchangeUDP(ctx, c, attempts, guard)
}

func dialUDP(endpoint netip.AddrPort, local *net.UDPAddr) (*net.UDPConn, error) {
	network := "udp4"
	if endpoint.Addr().Is6() {
		network = "udp6"
	}
	c, err := net.DialUDP(network, local, net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		return nil, problem("stun_unavailable")
	}
	return c, nil
}

// exchangeUDP borrows an already connected socket for one transaction.
// Cancellation and socket lifetime belong to the caller.
func exchangeUDP(ctx context.Context, c *net.UDPConn, attempts int, guard SendGuard) (Observation, error) {
	var out Observation
	deadline, _ := ctx.Deadline()
	if ctx.Err() != nil {
		return out, contextError(ctx)
	}
	request, id, e := NewRequest()
	if e != nil {
		return out, e
	}
	start := time.Now()
	rto := 500 * time.Millisecond
	send := func() error {
		write := func() error {
			if ctx.Err() != nil {
				return contextError(ctx)
			}
			if e := c.SetWriteDeadline(deadline); e != nil {
				return e
			}
			n, e := c.Write(request)
			if e != nil {
				return e
			}
			if n != len(request) {
				return problem("stun_unavailable")
			}
			return nil
		}
		if guard == nil {
			return write()
		}
		return guard(write)
	}
	if e = send(); e != nil {
		return out, guardedSendError(ctx, e)
	}
	out.Attempts = 1
	nextSend := time.Now().Add(rto)
	buffer := make([]byte, MaxPacket+1)
	discarded := 0
	for {
		if ctx.Err() != nil {
			return Observation{}, contextError(ctx)
		}
		readUntil := deadline
		if out.Attempts < attempts && nextSend.Before(readUntil) {
			readUntil = nextSend
		}
		if e = c.SetReadDeadline(readUntil); e != nil {
			if ctx.Err() != nil {
				return Observation{}, contextError(ctx)
			}
			return Observation{}, problem("stun_unavailable")
		}
		n, e := c.Read(buffer)
		if e != nil {
			if ctx.Err() != nil || !time.Now().Before(deadline) {
				return Observation{}, contextError(ctx)
			}
			if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
				if out.Attempts < attempts && !time.Now().Before(nextSend) {
					if e = send(); e != nil {
						return Observation{}, guardedSendError(ctx, e)
					}
					out.Attempts++
					rto *= 2
					nextSend = time.Now().Add(rto)
				}
				continue
			}
			if errors.Is(e, syscall.ECONNREFUSED) {
				return Observation{}, errUDPReadRefused
			}
			return Observation{}, problem("stun_unavailable")
		}
		if n > MaxPacket {
			return Observation{}, problem("stun_protocol")
		}
		if n >= 20 && string(buffer[8:20]) != string(id[:]) {
			discarded++
			if discarded > 16 {
				return Observation{}, problem("stun_invalid_response")
			}
			continue
		}
		packet, e := ParseResponse(buffer[:n], id)
		if e != nil {
			return Observation{}, e
		}
		if packet.Integrity || packet.ErrorCode == 401 || packet.ErrorCode == 438 {
			return Observation{}, problem("stun_auth_unsupported")
		}
		if packet.Alternate || packet.ErrorCode >= 300 && packet.ErrorCode < 400 {
			return Observation{}, problem("stun_redirect_unsupported")
		}
		if packet.ErrorCode != 0 {
			return Observation{}, problem("stun_server_error")
		}
		if ctx.Err() != nil {
			return Observation{}, contextError(ctx)
		}
		if !time.Now().Before(deadline) {
			return Observation{}, problem("stun_timeout")
		}
		out.Mapped = packet.Mapped
		out.Local = canonicalLocal(c.LocalAddr().(*net.UDPAddr).AddrPort())
		out.Fingerprint = packet.Fingerprint
		out.ElapsedMS = time.Since(start).Milliseconds()
		return out, nil
	}
}

func canonicalLocal(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

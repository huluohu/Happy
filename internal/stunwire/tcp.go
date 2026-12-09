package stunwire

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// ProbeTCP performs one unauthenticated Binding transaction on a dedicated
// loopback connection. It never follows a redirect or retransmits the request.
func ProbeTCP(parent context.Context, server string, timeout time.Duration) (Observation, error) {
	return ProbeTCPGuarded(parent, server, timeout, nil)
}

func ProbeTCPGuarded(parent context.Context, server string, timeout time.Duration, guard SendGuard) (Observation, error) {
	endpoint, err := Endpoint(server)
	if err != nil || parent == nil || timeout < 500*time.Millisecond || timeout > 3*time.Second {
		return Observation{}, problem("stun_invalid")
	}
	return probeTCP(parent, endpoint, timeout, guard)
}

func probeTCP(parent context.Context, endpoint netip.AddrPort, timeout time.Duration, guard SendGuard) (Observation, error) {
	return probeTCPFrom(parent, endpoint, timeout, guard, nil)
}

func probeTCPFrom(parent context.Context, endpoint netip.AddrPort, timeout time.Duration, guard SendGuard, local *net.TCPAddr) (Observation, error) {
	if parent.Err() != nil {
		return Observation{}, contextError(parent)
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	failIO := func(err error) error {
		if ctx.Err() != nil {
			return contextError(ctx)
		}
		if e, ok := err.(net.Error); ok && e.Timeout() || !time.Now().Before(deadline) {
			return problem("stun_timeout")
		}
		return problem("stun_unavailable")
	}
	network := "tcp4"
	if endpoint.Addr().Is6() {
		network = "tcp6"
	}
	start := time.Now()
	var dial net.Dialer
	if local != nil {
		dial.LocalAddr = local
	}
	guardError := func(err error) error {
		if ctx.Err() != nil {
			return contextError(ctx)
		}
		if errors.Is(err, context.Canceled) {
			return problem("stun_cancelled")
		}
		return err
	}
	if guard != nil {
		if err := guard(func() error { return ctx.Err() }); err != nil {
			return Observation{}, guardError(err)
		}
	}
	conn, err := dial.DialContext(ctx, network, endpoint.String())
	if err != nil {
		return Observation{}, failIO(err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return Observation{}, failIO(err)
	}
	request, transaction, err := NewRequest()
	if err != nil {
		return Observation{}, err
	}
	write := func() error {
		if ctx.Err() != nil {
			return contextError(ctx)
		}
		if n, err := conn.Write(request); err != nil || n != len(request) {
			return failIO(err)
		}
		return nil
	}
	if guard != nil {
		err = guard(write)
	} else {
		err = write()
	}
	if err != nil {
		return Observation{}, guardError(err)
	}
	var frame [MaxPacket]byte
	if _, err := io.ReadFull(conn, frame[:20]); err != nil {
		return Observation{}, failIO(err)
	}
	body := int(binary.BigEndian.Uint16(frame[2:4]))
	if body > MaxPacket-20 || body%4 != 0 || frame[0]&0xc0 != 0 ||
		binary.BigEndian.Uint32(frame[4:8]) != cookie {
		return Observation{}, problem("stun_protocol")
	}
	if _, err := io.ReadFull(conn, frame[20:20+body]); err != nil {
		return Observation{}, failIO(err)
	}
	packet, err := ParseResponse(frame[:20+body], transaction)
	if err != nil {
		return Observation{}, err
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
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return Observation{}, failIO(nil)
	}
	return Observation{Mapped: packet.Mapped, Local: canonicalLocal(conn.LocalAddr().(*net.TCPAddr).AddrPort()), Fingerprint: packet.Fingerprint, Attempts: 1, ElapsedMS: time.Since(start).Milliseconds()}, nil
}

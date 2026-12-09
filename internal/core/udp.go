package core

import (
	"net"
	"sync"
	"time"
)

// Maximum IPv4 UDP payload: 65,535-byte IP packet minus the minimum 20-byte
// IPv4 header and 8-byte UDP header. Keep this conservative common limit for
// both native socket families; IPv6 jumbograms are not supported.
const udpMaxDatagram = 65507

type udpRelay struct {
	diagnostic *forwardingObservation
	allow      func(net.Addr) bool
	conn       *net.UDPConn
	target     *net.UDPAddr
	idle       time.Duration
	limit      int
	inFlight   int
	budget     chan struct{}
	mu         sync.Mutex
	closed     bool
	failed     bool
	sessions   map[string]*udpAssociation
	workers    sync.WaitGroup
}
type udpAssociation struct {
	owner  *udpRelay
	conn   *net.UDPConn
	client *net.UDPAddr
	last   time.Time
	closed bool
}

func udpIdle(s Spec) time.Duration {
	n := s.UDPIdleSeconds
	if n == 0 {
		n = 30
	}
	return time.Duration(n) * time.Second
}
func udpLimit(s Spec) int {
	n := s.UDPMaxSessions
	if n == 0 {
		n = 32
	}
	return n
}
func newUDPRelay(s Spec, budget chan struct{}) (*udpRelay, error) {
	listenNetwork, e := forwardingSocketNetwork("udp", s.Listen)
	if e != nil {
		return nil, e
	}
	targetNetwork, e := forwardingSocketNetwork("udp", s.Target)
	if e != nil {
		return nil, e
	}
	listen, e := net.ResolveUDPAddr(listenNetwork, s.Listen)
	if e != nil {
		return nil, e
	}
	target, e := net.ResolveUDPAddr(targetNetwork, s.Target)
	if e != nil {
		return nil, e
	}
	c, e := net.ListenUDP(listenNetwork, listen)
	if e != nil {
		return nil, e
	}
	return &udpRelay{diagnostic: newForwardingObservation("udp"), allow: sourceAdmission(s), conn: c, target: target, idle: udpIdle(s), limit: udpLimit(s), budget: budget, sessions: map[string]*udpAssociation{}}, nil
}
func (u *udpRelay) start() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.workers.Add(1)
	u.mu.Unlock()
	go func() {
		defer u.workers.Done()
		buffer := make([]byte, udpMaxDatagram+1)
		for {
			n, client, e := u.conn.ReadFromUDP(buffer)
			if e != nil {
				u.stop(true)
				return
			}
			u.diagnostic.update("traffic_observed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.Received, 1) })
			if n > udpMaxDatagram {
				u.diagnostic.update("datagram_oversized", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.Oversized, 1) })
				continue
			}
			if u.allow != nil && !u.allow(client) || u.allow == nil && !client.IP.Equal(net.ParseIP("127.0.0.1")) && !client.IP.Equal(net.ParseIP("::1")) {
				u.diagnostic.update("source_rejected", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.SourceRejected, 1) })
				continue
			}
			session := u.association(client)
			if session == nil {
				continue
			}
			session.conn.SetWriteDeadline(time.Now().Add(time.Second))
			if written, err := session.conn.Write(buffer[:n]); err != nil || written != n {
				u.mu.Lock()
				if !u.closed && !session.closed {
					u.diagnostic.update("upstream_write_failed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.WriteFailures, 1) })
				}
				u.mu.Unlock()
				session.close()
			} else {
				u.diagnostic.update("traffic_observed", func(v *ForwardingDiagnostic) {
					forwardingAdd(&v.UDP.Forwarded, 1)
					forwardingAdd(&v.UDP.BytesToTarget, uint64(written))
				})
			}
		}
	}()
}
func (u *udpRelay) association(client *net.UDPAddr) *udpAssociation {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil
	}
	key := client.String()
	if s := u.sessions[key]; s != nil {
		s.last = time.Now()
		s.conn.SetReadDeadline(s.last.Add(u.idle))
		return s
	}
	if u.inFlight >= u.limit {
		u.diagnostic.update("session_budget_rejected", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.SessionRejected, 1) })
		return nil
	}
	select {
	case u.budget <- struct{}{}:
	default:
		u.diagnostic.update("global_budget_rejected", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.GlobalRejected, 1) })
		return nil
	}
	network := "udp6"
	if u.target.IP.To4() != nil {
		network = "udp4"
	}
	c, e := net.DialUDP(network, nil, u.target)
	if e != nil {
		u.diagnostic.update("dial_failed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.DialFailures, 1) })
		<-u.budget
		return nil
	}
	s := &udpAssociation{owner: u, conn: c, client: client, last: time.Now()}
	u.sessions[key] = s
	u.inFlight++
	u.diagnostic.update("", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.Active, 1) })
	c.SetReadDeadline(s.last.Add(u.idle))
	u.workers.Add(1)
	go s.replies()
	return s
}
func (s *udpAssociation) replies() {
	defer s.owner.workers.Done()
	defer s.close()
	buffer := make([]byte, udpMaxDatagram+1)
	u := s.owner
	for {
		n, e := s.conn.Read(buffer)
		if e != nil {
			if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
				u.mu.Lock()
				active := !u.closed && !s.closed && time.Since(s.last) < u.idle
				if active {
					s.conn.SetReadDeadline(s.last.Add(u.idle))
				}
				retired := false
				if !active {
					retired = s.retireLocked()
				}
				u.mu.Unlock()
				if retired {
					s.finishClose()
				}
				if active {
					continue
				}
			} else {
				u.mu.Lock()
				if !u.closed && !s.closed {
					u.diagnostic.update("upstream_read_failed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.ReadFailures, 1) })
				}
				u.mu.Unlock()
			}
			return
		}
		if n > udpMaxDatagram {
			u.diagnostic.update("reply_oversized", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.ReplyOversized, 1) })
			continue
		}
		u.mu.Lock()
		if u.closed || s.closed {
			u.mu.Unlock()
			return
		}
		s.last = time.Now()
		s.conn.SetReadDeadline(s.last.Add(u.idle))
		u.mu.Unlock()
		u.conn.SetWriteDeadline(time.Now().Add(time.Second))
		if written, err := u.conn.WriteToUDP(buffer[:n], s.client); err != nil || written != n {
			u.mu.Lock()
			if !u.closed && !s.closed {
				u.diagnostic.update("client_write_failed", func(v *ForwardingDiagnostic) { forwardingAdd(&v.UDP.ReplyFailures, 1) })
			}
			u.mu.Unlock()
			return
		} else {
			u.diagnostic.update("traffic_observed", func(v *ForwardingDiagnostic) {
				forwardingAdd(&v.UDP.Replied, 1)
				forwardingAdd(&v.UDP.BytesToClient, uint64(written))
			})
		}
	}
}

// retireLocked removes the association atomically with the decision to expire it.
func (s *udpAssociation) retireLocked() bool {
	if s.closed {
		return false
	}
	s.closed = true
	u := s.owner
	if u.sessions[s.client.String()] == s {
		delete(u.sessions, s.client.String())
	}
	return true
}
func (s *udpAssociation) close() {
	u := s.owner
	u.mu.Lock()
	retired := s.retireLocked()
	u.mu.Unlock()
	if retired {
		s.finishClose()
	}
}

// Admission remains held until the actual socket is closed, including retirement.
func (s *udpAssociation) finishClose() {
	s.conn.Close()
	u := s.owner
	u.mu.Lock()
	u.inFlight--
	u.diagnostic.release()
	u.mu.Unlock()
	<-u.budget
}
func (u *udpRelay) healthy() bool { u.mu.Lock(); defer u.mu.Unlock(); return !u.closed && !u.failed }

// A worker may stop its sockets without waiting for itself. The owner waits in close.
func (u *udpRelay) stop(failed bool) {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	if failed {
		// Publish and freeze the terminal cause together; an upstream
		// response already in flight cannot overwrite the failure.
		u.diagnostic.stopWithCode("listener_failed")
	} else {
		u.diagnostic.stop()
	}
	u.closed = true
	u.failed = failed
	all := make([]*udpAssociation, 0, len(u.sessions))
	for _, s := range u.sessions {
		all = append(all, s)
	}
	u.mu.Unlock()
	u.conn.Close()
	for _, s := range all {
		s.close()
	}
}
func (u *udpRelay) close() { u.stop(false); u.workers.Wait() }

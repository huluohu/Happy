package wolwire

import (
	"context"
	"sync"
	"time"
)

type Disposition uint8

const (
	NotInvoked Disposition = iota
	InvokedUncertain
	Accepted102
)

type SendResult struct {
	Disposition Disposition
	Code        string
}
type PreparedSender interface {
	WriteOnce(deadline time.Time) SendResult
	Close() error
}
type Adapter interface {
	Interfaces() (InterfaceInventory, error)
	Prepare(context.Context, Target, [102]byte) (PreparedSender, error)
}

type payloadSocket interface {
	write(time.Time) (int, error)
	Close() error
}
type systemAdapter struct {
	open      func(Target, [102]byte) (payloadSocket, error)
	inventory func() (InterfaceInventory, error)
}

// NewSystemAdapter has no end-user switches or fixture selectors. Construction
// does not enumerate interfaces or create a socket.
func NewSystemAdapter() Adapter {
	return systemAdapter{open: openPlatformSocket, inventory: platformInterfaces}
}
func (a systemAdapter) Interfaces() (InterfaceInventory, error) { return a.inventory() }

func contextFailure(ctx context.Context) error {
	switch ctx.Err() {
	case context.Canceled:
		return errCancelled
	case context.DeadlineExceeded:
		return errDeadline
	}
	return nil
}

// Prepare validates only immutable packet/target shape. The caller still owns
// authority, policy and the fresh metadata guard immediately before WriteOnce.
func (a systemAdapter) Prepare(ctx context.Context, target Target, packet [102]byte) (PreparedSender, error) {
	expected, err := MagicPacket(target.Config.MAC)
	if !validTargetShape(target) || err != nil || expected != packet || ctx == nil {
		return nil, errInvalid
	}
	if err := contextFailure(ctx); err != nil {
		return nil, err
	}
	socket, err := a.open(target, packet)
	if err != nil || socket == nil {
		if socket != nil {
			_ = socket.Close()
		}
		if err == errPlatformUnsupported {
			return nil, errPlatformUnsupported
		}
		return nil, errPrepareFailed
	}
	if err := contextFailure(ctx); err != nil {
		_ = socket.Close()
		return nil, err
	}
	return &preparedSender{ctx: ctx, socket: socket}, nil
}

type preparedSender struct {
	mu       sync.Mutex
	ctx      context.Context
	socket   payloadSocket
	done     bool
	result   SendResult
	closed   bool
	closeErr error
}

func (s *preparedSender) closeLocked() error {
	if !s.closed {
		s.closed = true
		if s.socket.Close() != nil {
			s.closeErr = errPrepareFailed
		}
	}
	return s.closeErr
}
func (s *preparedSender) finishLocked(result SendResult) SendResult {
	s.done = true
	s.result = result
	_ = s.closeLocked()
	return result
}

// WriteOnce serializes Close with the invocation boundary. Native sockets are
// nonblocking: exactly one sendmsg, including on EINTR/EAGAIN, and no poll/retry.
// Even an OS error returned with zero bytes is uncertain after that invocation.
func (s *preparedSender) WriteOnce(deadline time.Time) SendResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return s.result
	}
	if err := contextFailure(s.ctx); err != nil {
		return s.finishLocked(SendResult{NotInvoked, err.Error()})
	}
	now := time.Now()
	if !deadline.After(now) {
		return s.finishLocked(SendResult{NotInvoked, "wol_deadline"})
	}
	if bound := now.Add(250 * time.Millisecond); deadline.After(bound) {
		deadline = bound
	}
	if bound, ok := s.ctx.Deadline(); ok && deadline.After(bound) {
		deadline = bound
	}
	if !deadline.After(time.Now()) {
		return s.finishLocked(SendResult{NotInvoked, "wol_deadline"})
	}
	if err := contextFailure(s.ctx); err != nil {
		return s.finishLocked(SendResult{NotInvoked, err.Error()})
	}
	// Hold the mutex through the single bounded call. Once invoked, neither
	// cancellation nor Close can establish a different or weaker cached result.
	n, err := s.socket.write(deadline)
	result := SendResult{InvokedUncertain, "wol_send_unknown"}
	if n == 102 && err == nil {
		result = SendResult{Accepted102, ""}
	}
	return s.finishLocked(result)
}
func (s *preparedSender) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.done {
		s.done = true
		s.result = SendResult{NotInvoked, "wol_cancelled"}
	}
	return s.closeLocked()
}

// socketSystem is a package-private syscall seam, not a runtime adapter option.
// Tests substitute these operations without accessing host NIC metadata.
type socketSystem struct {
	socket      func() (int, error)
	closeOnExec func(int)
	nonblock    func(int) error
	bind        func(int, [4]byte) error
	broadcast   func(int) error
	confine     func(int, int, [4]byte) ([]byte, error)
	send        func(int, []byte, []byte, [4]byte, int) (int, error)
	close       func(int) error
}
type nativeSocket struct {
	fd          int
	packet      [102]byte
	destination [4]byte
	port        int
	control     []byte
	system      socketSystem
}

func newNativeSocket(target Target, packet [102]byte, system socketSystem) (payloadSocket, error) {
	fd, err := system.socket()
	if err != nil {
		return nil, err
	}
	destination, _ := ipv4(target.Config.DestinationIPv4)
	source, _ := ipv4(target.Config.SourceIPv4)
	socket := &nativeSocket{fd: fd, packet: packet, destination: destination.As4(), port: target.Config.Port, system: system}
	system.closeOnExec(fd)
	if err = system.nonblock(fd); err != nil {
		return socket, err
	}
	if err = system.bind(fd, source.As4()); err != nil {
		return socket, err
	}
	if target.Config.Mode == "directed-broadcast" {
		if err = system.broadcast(fd); err != nil {
			return socket, err
		}
	}
	socket.control, err = system.confine(fd, target.InterfaceIndex, source.As4())
	if err != nil {
		return socket, err
	}
	return socket, nil
}

// Deadline admission happens immediately before this call in WriteOnce. The
// native fd and MSG_DONTWAIT are nonblocking, so the payload call never waits
// for readiness and is stronger than the 250 ms maximum wait budget.
func (s *nativeSocket) write(_ time.Time) (int, error) {
	return s.system.send(s.fd, s.packet[:], s.control, s.destination, s.port)
}
func (s *nativeSocket) Close() error { return s.system.close(s.fd) }

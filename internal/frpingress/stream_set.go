//go:build linux

package frpingress

import (
	"context"
	"errors"
	"net"
	"sync"
)

// Bound construction to the controller-approved roster. There is no late
// registration API: traffic cannot mint keys or create map entries.
const maxStreamServices = 64

type streamKey struct{ _ byte }

// streamSet tracks already-authorized connections. The authenticated
// controller binds its service identities to these opaque in-memory keys.
type streamSet struct {
	mu     sync.Mutex
	states map[*streamKey]*streamState
}

func newStreamSet(count int) (*streamSet, []*streamKey, error) {
	if count < 1 || count > maxStreamServices {
		return nil, nil, ErrInvalidRoute
	}
	set := &streamSet{states: make(map[*streamKey]*streamState, count)}
	keys := make([]*streamKey, count)
	for i := range keys {
		key := new(streamKey)
		keys[i] = key
		set.states[key] = &streamState{}
	}
	return set, keys, nil
}

func (g *streamSet) fenced(key *streamKey) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.states[key]
	return s == nil || s.withdrawn
}

// originalCurrent proves only that this exact admitted member is still
// owned and owns a work endpoint. It never asserts TCP identity or that the endpoint can transfer.
func (g *streamSet) originalCurrent(c *ordinaryStream) bool {
	if c == nil || c.owner != g {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.states[c.key]
	if state == nil || state.withdrawn || c.released || c.back == nil || c.workPhase != 2 {
		return false
	}
	_, ok := state.active[c]
	return ok
}

type streamState struct {
	withdrawn bool
	drained   chan struct{}
	active    map[*ordinaryStream]struct{}
}

type ordinaryStream struct {
	witness     *ordinaryLease
	owner       *streamSet
	key         *streamKey
	front, back net.Conn
	cancel      context.CancelFunc
	// Protected by owner.mu. Removing the stream requires both the
	// handler's release and the return of any scheduled withdrawal Close.
	closing, released bool
	workPhase         uint8
	returnAdmission   func()
}

func (g *streamSet) admit(ctx context.Context, key *streamKey, front net.Conn, cancel context.CancelFunc) *ordinaryStream {
	if front == nil || cancel == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.states[key]
	if s == nil || s.withdrawn || ctx.Err() != nil {
		return nil
	}
	if s.active == nil {
		s.active = make(map[*ordinaryStream]struct{})
	}
	c := &ordinaryStream{owner: g, key: key, front: front, cancel: cancel}
	s.active[c] = struct{}{}
	return c
}

// A refused back remains with the caller, which must close it before release.
func (g *streamSet) attach(ctx context.Context, c *ordinaryStream, back net.Conn) bool {
	if c == nil || c.owner != g || back == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.states[c.key]
	if _, registered := s.active[c]; !registered || s.withdrawn || c.back != nil || ctx.Err() != nil {
		return false
	}
	c.back = back
	return true
}

// Phase one records an inner returned StartWork callback. Phase two is
// only the surrounding stock one-shot shim's accepted synchronous result.
// Either a fence or owning handler release prevents an advance.
func (g *streamSet) advanceWorkPhase(ctx context.Context, c *ordinaryStream, phase uint8) bool {
	if c == nil || c.owner != g || ctx.Err() != nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.states[c.key]
	if state == nil || state.withdrawn || c.released || c.workPhase+1 != phase || phase > 2 || c.back == nil || ctx.Err() != nil {
		return false
	}
	// A stream can attach only once. Its start handler owns this unique
	// endpoint from attach until the callback and handler settle.
	if _, ok := state.active[c]; !ok {
		return false
	}
	c.workPhase = phase
	return true
}

// Call only once the owning handler has finished and closed its endpoints.
func (g *streamSet) release(c *ordinaryStream) {
	g.releaseAfter(c, nil)
}

// returnAdmission is an optional nonblocking release of this stream's
// guaranteed existing slot; it runs before making settled state observable.
func (g *streamSet) releaseAfter(c *ordinaryStream, returnAdmission func()) {
	if c == nil || c.owner != g {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.states[c.key]
	if _, registered := s.active[c]; !registered || c.released {
		return
	}
	c.released, c.returnAdmission = true, returnAdmission
	g.settleLocked(s, c)
}

func (g *streamSet) settleLocked(s *streamState, c *ordinaryStream) {
	if c.closing || !c.released {
		return
	}
	delete(s.active, c)
	if c.returnAdmission != nil {
		c.returnAdmission()
	}
	if s.withdrawn && len(s.active) == 0 {
		close(s.drained)
	}
}

func (g *streamSet) finishWithdrawalClose(c *ordinaryStream) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.states[c.key]
	c.closing = false
	g.settleLocked(s, c)
}

func (g *streamSet) withdraw(ctx context.Context, key *streamKey) (bool, error) {
	done, err := g.beginWithdraw(key)
	if err != nil {
		return false, err
	}
	return waitStreamDrain(ctx, done)
}

func (g *streamSet) beginWithdraw(key *streamKey) (<-chan struct{}, error) {
	g.mu.Lock()
	s := g.states[key]
	if s == nil {
		g.mu.Unlock()
		return nil, ErrInvalidRoute
	}
	if !s.withdrawn {
		s.withdrawn = true
		s.drained = make(chan struct{})
		if len(s.active) == 0 {
			close(s.drained)
		} else {
			closing := make([]*ordinaryStream, 0, len(s.active))
			for c := range s.active {
				c.cancel()
				c.closing = true
				closing = append(closing, c)
			}
			// Exactly one worker per withdrawn slot. Member endpoints
			// cannot change after their slot is fenced. No lock spans I/O
			// and the wait is bounded even while a Close remains entered.
			go func() {
				for _, c := range closing {
					_ = c.front.Close()
					if c.back != nil {
						_ = c.back.Close()
					}
					g.finishWithdrawalClose(c)
				}
			}()
		}
	}
	done := s.drained
	g.mu.Unlock()
	return done, nil
}

func waitStreamDrain(ctx context.Context, done <-chan struct{}) (bool, error) {
	ctx, stopWait := context.WithTimeout(ctx, drainTimeout)
	defer stopWait()
	// Prefer completed proof when both cancellation and drain are observed.
	select {
	case <-done:
		return true, nil
	default:
	}
	select {
	case <-done:
		return true, nil
	case <-ctx.Done():
		select {
		case <-done:
			return true, nil
		default:
		}
		return false, errors.Join(ErrDrainUnconfirmed, ctx.Err())
	}
}

//go:build linux

package frpingress

import (
	"context"
	"net"
)

// Private shape for the exact stock visitor stream seam. Only a verified
// ordinary route binding can create one. It exposes no raw stock connector
// name, plugin payload, RunID, credential, or authority registration.
type ordinaryStockStream struct {
	lease   *ordinaryLease
	current func() bool
}

func (s *ordinaryStockStream) Current() bool {
	return s != nil && s.current != nil && s.current() && s.lease.workCurrent()
}

func (s *ordinaryStockStream) StartWork(conn net.Conn, start func() error) error {
	if !s.Current() || start == nil {
		return ErrRetirementStale
	}
	return s.lease.startWork(conn, func() error {
		if !s.Current() {
			return ErrRetirementStale
		}
		return start()
	})
}

func (s *ordinaryStockStream) ConfirmWorkStarted() bool {
	return s.Current() && s.lease.confirmStarted()
}

func (s *ordinaryStockStream) Finish() {
	if s != nil && s.lease != nil {
		s.lease.finish()
	}
}

// The stock helper must supply already-verified control instance provenance
// and a globally reviewed opaque route ID, not construct either from a
// network label. No full vendor resolver is supplied here.
func (a *ordinaryAuthority) bindStock(route [32]byte, cp *ordinaryControlEvidence) (func(net.Conn) (*ordinaryStockStream, error), error) {
	admit, err := a.bind(route, cp)
	if err != nil {
		return nil, err
	}
	generation, principal, lifetime := cp.generation, cp.principal, cp.live
	current := func() bool {
		return lifetime.Err() == nil && cp.generation == generation && cp.principal == principal && a.verify(cp)
	}
	return func(front net.Conn) (*ordinaryStockStream, error) {
		if !current() {
			return nil, ErrRetirementStale
		}
		lease := admit(front)
		if lease == nil {
			return nil, ErrRetirementUnavailable
		}
		return &ordinaryStockStream{lease, current}, nil
	}, nil
}

// ordinaryApprovedStockBinding is private to the managed helper. The
// provisioned route and verified Control instance come from internal
// capabilities, not FRP client labels or plugin metadata.
type ordinaryApprovedStockBinding struct {
	authority                    *ordinaryAuthority
	route, principal, generation [32]byte
	control                      *ordinaryControlEvidence
	lifetime                     context.Context
}

// approveStockBinding is called only after independently validating the
// helper's approved route-to-control assignment. verify must attest the
// actual live Control instance, not merely its claimed account.
func (a *ordinaryAuthority) approveStockBinding(route [32]byte, control *ordinaryControlEvidence) (*ordinaryApprovedStockBinding, error) {
	if a == nil || control == nil || control.live == nil || control.live.Err() != nil || control.generation == ([32]byte{}) {
		return nil, ErrRetirementUnavailable
	}
	row, ok := a.routes[route]
	if !ok || row.principal != control.principal || !a.verify(control) {
		return nil, ErrRetirementUnavailable
	}
	return &ordinaryApprovedStockBinding{authority: a, route: route, principal: control.principal,
		generation: control.generation, control: control, lifetime: control.live}, nil
}

// resolveStockBinding consumes the reviewed route via bindStock's one-time
// registration. A different control object with the same principal and
// generation cannot inherit it, nor can an approval cross authorities.
func (a *ordinaryAuthority) resolveStockBinding(approved *ordinaryApprovedStockBinding, control *ordinaryControlEvidence) (func(net.Conn) (*ordinaryStockStream, error), error) {
	if a == nil || approved == nil || approved.authority != a || control == nil || approved.control != control ||
		approved.lifetime == nil || approved.lifetime.Err() != nil || approved.generation != control.generation ||
		approved.principal != control.principal || control.live == nil || control.live.Err() != nil || !a.verify(control) {
		return nil, ErrRetirementUnavailable
	}
	return a.bindStock(approved.route, control)
}

//go:build linux

package frpingress

import (
	"context"
	"crypto/sha256"
	"net"
	"sync"
)

type ordinaryAuthorityPins struct {
	scope                                  ordinaryScope
	installation, manifest, helper, routes [32]byte
}

type ordinaryAuthorityRoute struct {
	route     [32]byte
	service   ordinaryService
	principal [32]byte
}

// Internal projection of an actual, independently authenticated Control
// instance. No path manufactures this record from a user/RunID or a wire tuple.
type ordinaryControlEvidence struct {
	principal, generation [32]byte
	live                  context.Context
}

type ordinaryBoundControl struct {
	env                   *ordinaryControlEvidence
	principal, generation [32]byte
	lifetime              context.Context
}

type ordinaryGenerationReview struct {
	authority *ordinaryAuthority
	row       ordinaryAuthorityRoute
	bound     *ordinaryBoundControl
	sibling   *ordinaryLease
	version   uint64
	request   [32]byte
}

func (r *ordinaryGenerationReview) current(a *ordinaryAuthority, service ordinaryService, version uint64, request [32]byte) bool {
	if r == nil || a == nil || r.authority != a || r.row.service != service || r.version != version || r.request != request || r.bound == nil {
		return false
	}
	return r.bound.current(a) && r.siblingCurrent(a)
}

func (b *ordinaryBoundControl) current(a *ordinaryAuthority) bool {
	return b != nil && b.lifetime.Err() == nil && b.env.principal == b.principal && b.env.generation == b.generation && a.verify(b.env)
}

func (r *ordinaryGenerationReview) siblingCurrent(a *ordinaryAuthority) bool {
	if r == nil || a == nil || r.authority != a || r.sibling == nil || r.sibling.manager != a.manager {
		return false
	}
	l := r.sibling
	return l.control.current(a) && l.context.Err() == nil && a.manager.streams.originalCurrent(l.member)
}

// This private constructor is an installed trusted-registrar seam. It does
// not perform owner approval or project arbitrary wire labels into authority.
func (a *ordinaryAuthority) reviewGeneration(route, siblingRoute [32]byte, sibling *ordinaryLease, version uint64, request [32]byte) (*ordinaryGenerationReview, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	row, ok := a.routes[route]
	peer, peerOK := a.routes[siblingRoute]
	var peerBound = a.used[siblingRoute]
	if !ok || !peerOK || row.service == peer.service || sibling == nil ||
		peerBound == nil || sibling.control != peerBound || request == ([32]byte{}) || version == 0 {
		return nil, ErrRetirementStale
	}
	r := &ordinaryGenerationReview{a, row, a.used[route], sibling, version, request}
	if !r.current(a, row.service, version, request) {
		return nil, ErrRetirementStale
	}
	return r, nil
}

type ordinaryAuthority struct {
	mu      sync.Mutex
	manager *ordinaryManager
	scope   ordinaryScope
	routes  map[[32]byte]ordinaryAuthorityRoute
	used    map[[32]byte]*ordinaryBoundControl
	// Must be local, nonblocking, and resolve an actual independently verified
	// control instance. No authorization adapter is installed by this package.
	verify func(*ordinaryControlEvidence) bool
}

func ordinaryAuthorityRoutesSeal(routes []ordinaryAuthorityRoute) ([32]byte, error) {
	var digest [32]byte
	if len(routes) < 2 || len(routes) > ordinaryLimit {
		return digest, ErrRetirementUnavailable
	}
	h := sha256.New()
	_, _ = h.Write([]byte("happy:frp:ordinary-authority-roster:v1\x00"))
	names := make(map[[32]byte]bool, len(routes))
	services := make(map[ordinaryService]bool, len(routes))
	for _, entry := range routes {
		if entry.route == ([32]byte{}) || entry.service == (ordinaryService{}) || entry.principal == ([32]byte{}) || names[entry.route] || services[entry.service] {
			return digest, ErrRetirementUnavailable
		}
		names[entry.route], services[entry.service] = true, true
		_, _ = h.Write(entry.route[:])
		_, _ = h.Write(entry.service[:])
		_, _ = h.Write(entry.principal[:])
	}
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

// claimedApproved comes from independent release review, measured from the
// verified local launcher. Equality does not make unverified inputs trusted.
// The already-open manager supplies the independently held listener epoch and
// installed release binding; this constructor rejects a roster outside it.
func newOrdinaryAuthority(m *ordinaryManager, claimedApproved, measured ordinaryAuthorityPins, routes []ordinaryAuthorityRoute, verify func(*ordinaryControlEvidence) bool) (*ordinaryAuthority, error) {
	if m == nil || verify == nil || claimedApproved != measured || measured.installation == ([32]byte{}) {
		return nil, ErrRetirementUnavailable
	}
	digest, err := ordinaryAuthorityRoutesSeal(routes)
	if err != nil || digest != measured.routes {
		return nil, ErrRetirementUnavailable
	}
	profile := ordinaryProfile{owner: measured.scope.owner, manifest: measured.manifest, helper: measured.helper}
	roster := make(map[[32]byte]ordinaryAuthorityRoute, len(routes))
	for _, entry := range routes {
		roster[entry.route] = entry
		profile.services = append(profile.services, entry.service)
	}
	binding, err := profile.binding()
	if err != nil {
		return nil, ErrRetirementUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.authority != nil || !m.liveCurrent(m.boot, measured.scope) || binding != m.current.Binding {
		return nil, ErrRetirementUnavailable
	}
	m.authority = &ordinaryAuthority{manager: m, scope: measured.scope, routes: roster, used: make(map[[32]byte]*ordinaryBoundControl, len(routes)), verify: verify}
	return m.authority, nil
}

// Allocate each reviewed route once in this private helper epoch. Reconnect
// or supersession requires an independently reviewed new listener epoch; do not
// replace a registration on runtime-reported names or reuse its admission.
func (a *ordinaryAuthority) bind(route [32]byte, cp *ordinaryControlEvidence) (func(net.Conn) *ordinaryLease, error) {
	row, ok := a.routes[route]
	if !ok || cp == nil || cp.principal != row.principal || cp.generation == ([32]byte{}) || cp.live == nil || cp.live.Err() != nil || !a.verify(cp) {
		return nil, ErrRetirementUnavailable
	}
	generation, lifetime := cp.generation, cp.live
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, present := a.used[route]; present {
		return nil, ErrRetirementStale
	}
	a.manager.mu.Lock()
	defer a.manager.mu.Unlock()
	// Resume retains the entire pinned roster. Refuse a retired proxy at
	// registration as well as at data admission; only a surviving service
	// may acquire a control slot in this new helper epoch.
	i, known := a.manager.index[row.service]
	if !known || !a.manager.liveCurrent(lifetime, a.scope) || a.manager.current.Retired[i] != "" {
		return nil, ErrRetirementUnavailable
	}
	bound := &ordinaryBoundControl{cp, row.principal, generation, lifetime}
	a.used[route] = bound
	return func(front net.Conn) *ordinaryLease {
		if cp.generation != generation || cp.principal != row.principal || lifetime.Err() != nil || !a.verify(cp) {
			return nil
		}
		lease := a.manager.admit(lifetime, a.scope, row.service, front)
		if lease != nil {
			lease.control = bound
		}
		return lease
	}, nil
}

// Review only an already joined sibling on the authenticated helper's own
// roster. Never select a replacement after the durable operation begins.
func (a *ordinaryAuthority) reviewPipeTarget(service ordinaryService, version uint64, request [32]byte) (*ordinaryGenerationReview, error) {
	var target [32]byte
	for route, row := range a.routes {
		if row.service == service {
			target = route
			break
		}
	}
	if target == ([32]byte{}) {
		return nil, ErrRetirementStale
	}
	for peer, row := range a.routes {
		if row.service == service {
			continue
		}
		m := a.manager
		key := m.keys[m.index[row.service]]
		m.streams.mu.Lock()
		var peers []*ordinaryLease
		for stream := range m.streams.states[key].active {
			if stream.witness != nil {
				peers = append(peers, stream.witness)
			}
		}
		m.streams.mu.Unlock()
		for _, lease := range peers {
			if review, err := a.reviewGeneration(target, peer, lease, version, request); err == nil {
				return review, nil
			}
		}
	}
	return nil, ErrRetirementStale
}

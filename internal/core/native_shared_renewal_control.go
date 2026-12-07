package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"sync/atomic"
)

const pairRenewalMaxRevision = 9007199254740991

type frontendPairRenewalDisk struct {
	Binding  string `json:"binding"`
	Revision uint64 `json:"revision"`
	Enabled  bool   `json:"enabled"`
}

func (d *frontendPairRenewalDisk) UnmarshalJSON(raw []byte) error {
	type plain frontendPairRenewalDisk
	keys := []string{"binding", "revision", "enabled"}
	if _, err := wolExactObject(raw, keys, keys); err != nil || json.Unmarshal(raw, (*plain)(d)) != nil ||
		!frontendHex(d.Binding, 32) || d.Revision == 0 || d.Revision > pairRenewalMaxRevision {
		return fail("frontend_acme_control_invalid")
	}
	return nil
}

type FrontendPairRenewalCommand struct {
	Binding  string  `json:"binding"`
	Revision *uint64 `json:"revision"`
	Action   string  `json:"action"`
	Confirm  bool    `json:"confirm"`
}
type FrontendPairRenewalStatus struct {
	Listen           string   `json:"listen"`
	Hosts            []string `json:"hosts"`
	Binding          string   `json:"binding"`
	Revision         uint64   `json:"revision"`
	Enabled          bool     `json:"enabled"`
	Phase            string   `json:"phase"`
	ActiveLeafSHA256 string   `json:"activeLeafSHA256"`
}

type frontendRenewalControl struct {
	binding        string
	profileCurrent func() bool
	// Written under Gateway.mu. The worker only writes phase and never needs that lock.
	stop      context.CancelFunc
	done      chan struct{}
	uncertain bool
	phase     atomic.Uint32
}

const (
	pairIdle uint32 = iota
	pairScheduled
	pairCompleted
	pairStopped
)

// Startup reconciliation is read only and is independent of write authorization.
// Only the exact enrolled scope and the proven native worker can be enabled here.
func (n *nativeSharedTLS) initPairControl() {
	a := n.paired
	raw, _ := json.Marshal(struct {
		Enrollment, Plan, Profile [32]byte
		Revision                  uint64
		Routes                    map[string][32]byte
	}{n.digest, a.plan.hash, a.profile.hash, n.revision, n.rules})
	sum := sha256.Sum256(raw)
	n.control = &frontendRenewalControl{binding: hex.EncodeToString(sum[:]), profileCurrent: a.siteAuthority}
	if a.finished {
		n.control.phase.Store(pairCompleted)
	}
}

func (n *nativeSharedTLS) updatePairWorkerLocked() {
	c := n.control
	if c == nil || c.uncertain || c.done != nil || n.ctx.Err() != nil || n.paired.finished {
		return
	}
	ctx, stop := context.WithCancel(n.ctx)
	done := make(chan struct{})
	c.stop, c.done = stop, done
	c.phase.Store(pairScheduled)
	n.workers.Add(1)
	go func() {
		defer n.workers.Done()
		defer close(done)
		defer stop()
		changed, err := n.paired.Run(ctx, n.sites[n.pairApex].tls)
		if err == nil && (changed || n.paired.finished) {
			n.paired.finished = true
			c.phase.Store(pairCompleted)
			if changed {
				log.Print("Frontend DNS-01 certificate activated for both approved hosts.")
			}
		} else if ctx.Err() == nil {
			c.phase.Store(pairStopped)
			log.Print("Frontend DNS-01 renewal stopped without confirmed activation; no automatic retry.")
		} else {
			c.phase.Store(pairIdle)
		}
	}()
}
func (n *nativeSharedTLS) pausePairWorkerLocked() {
	c := n.control
	if c.done == nil {
		return
	}
	c.stop()
	<-c.done // Confirmation follows drainage, not merely a cancellation request.
	c.done, c.stop = nil, nil
}

func (g *Gateway) pairRenewalStatusLocked() *FrontendPairRenewalStatus {
	n := g.nativeSharedTLS
	if n == nil || n.control == nil {
		return nil
	}
	c := n.control
	row := g.state.FrontendPairRenewal
	s := &FrontendPairRenewalStatus{Listen: n.listen, Hosts: []string{n.pairApex, n.pairChild}, Binding: c.binding, Phase: "paused"}
	if row != nil {
		s.Revision = row.Revision
		s.Enabled = row.Binding == c.binding && row.Enabled
	}
	leaf := n.sites[n.pairApex].tls
	leaf.mu.RLock()
	s.ActiveLeafSHA256 = hex.EncodeToString(leaf.leaf[:])
	leaf.mu.RUnlock()
	switch {
	case c.uncertain || g.state.WriteBlocked || n.ctx.Err() != nil:
		s.Phase = "unknown"
	case !c.profileCurrent():
		s.Phase = "profile_changed"
	case !s.Enabled:
	case c.phase.Load() == pairCompleted:
		s.Phase = "completed"
	case c.phase.Load() == pairStopped:
		s.Phase = "stopped"
	default:
		s.Phase = "scheduled"
	}
	return s
}
func (g *Gateway) SetFrontendPairRenewal(p Principal, d FrontendPairRenewalCommand) (*FrontendPairRenewalStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return nil, e
	}
	if d.Revision == nil || !d.Confirm || (d.Action != "enable" && d.Action != "pause") || !frontendHex(d.Binding, 32) {
		return nil, fail("confirmation_required")
	}
	n := g.nativeSharedTLS
	current := g.pairRenewalStatusLocked()
	if g.closed || current == nil || current.Binding != d.Binding || current.Revision != *d.Revision ||
		*d.Revision >= pairRenewalMaxRevision || !n.pinnedRules(g) {
		return nil, fail("config_conflict")
	}
	if current.Phase == "unknown" {
		return nil, fail("recovery_required")
	}
	enable := d.Action == "enable"
	if enable && current.Phase == "profile_changed" {
		return nil, fail("config_conflict")
	}
	if current.Enabled == enable {
		return current, nil
	}
	if !enable {
		n.pausePairWorkerLocked()
	}
	// One durable, non-secret decision; cancellation is ordered before its
	// acknowledgement, dispatch is ordered after durable grant acknowledgment.
	next := g.state
	next.FrontendPairRenewal = &frontendPairRenewalDisk{Binding: d.Binding, Revision: *d.Revision + 1, Enabled: enable}
	if e := g.writer.Save(next); e != nil {
		n.pausePairWorkerLocked()
		n.control.uncertain = true
		return nil, fail("outcome_unknown")
	}
	g.state.FrontendPairRenewal = next.FrontendPairRenewal
	if enable {
		n.updatePairWorkerLocked()
	}
	return g.pairRenewalStatusLocked(), nil
}

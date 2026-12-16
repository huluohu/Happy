package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

const pairRenewalMaxRevision = 9007199254740991

type composeActivationPin struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type frontendPairRenewalDisk struct {
	Binding           string                `json:"binding"`
	Revision          uint64                `json:"revision"`
	Enabled           bool                  `json:"enabled"`
	HandoffRevoked    bool                  `json:"handoffRevoked,omitempty"`
	ComposeMapping    *composeMappingDisk   `json:"composeMapping,omitempty"`
	GrantExtension    string                `json:"grantExtension,omitempty"`
	GrantScope        string                `json:"grantScope,omitempty"`
	ComposeActivation *composeActivationPin `json:"composeActivation,omitempty"`
}

func (d *frontendPairRenewalDisk) UnmarshalJSON(raw []byte) error {
	type plain frontendPairRenewalDisk
	keys := []string{"binding", "revision", "enabled"}
	fields, err := wolExactObject(raw, append([]string{"handoffRevoked", "composeMapping", "grantExtension", "grantScope", "composeActivation"}, keys...), keys)
	if err != nil || json.Unmarshal(raw, (*plain)(d)) != nil ||
		!frontendHex(d.Binding, 32) || d.Revision == 0 || d.Revision > pairRenewalMaxRevision {
		return fail("frontend_acme_control_invalid")
	}
	if pin, found := fields["composeActivation"]; found {
		pinKeys := []string{"device", "inode"}
		if _, err := wolExactObject(pin, pinKeys, pinKeys); err != nil || d.ComposeActivation == nil || d.ComposeActivation.Inode == 0 {
			return fail("frontend_acme_control_invalid")
		}
	}
	if _, found := fields["grantScope"]; found && (!frontendHex(d.GrantScope, 32) || d.GrantExtension == "") {
		return fail("frontend_acme_control_invalid")
	}
	if _, found := fields["grantExtension"]; found {
		if _, ok := parseGrantExtension(d.GrantExtension); !ok {
			return fail("frontend_acme_control_invalid")
		}
	}
	return nil
}

type FrontendPairRenewalCommand struct {
	Binding        string  `json:"binding"`
	Revision       *uint64 `json:"revision"`
	Action         string  `json:"action"`
	Confirm        bool    `json:"confirm"`
	ConfirmMapping bool    `json:"confirmMapping,omitempty"`
	ConfirmHandoff bool    `json:"confirmHandoff,omitempty"`
	RenewalDays    int     `json:"renewalDays,omitempty"`
	Review         string  `json:"review,omitempty"`
}
type FrontendHandoffStatus struct {
	Label    string `json:"label"`
	Service  string `json:"service"`
	Phase    string `json:"phase"`
	Renewals int    `json:"renewals,omitempty"`
}

type FrontendPairRenewalStatus struct {
	Listen           string                        `json:"listen"`
	Hosts            []string                      `json:"hosts"`
	Binding          string                        `json:"binding"`
	Revision         uint64                        `json:"revision"`
	Enabled          bool                          `json:"enabled"`
	Phase            string                        `json:"phase"`
	ActiveLeafSHA256 string                        `json:"activeLeafSHA256"`
	GrantExpires     *time.Time                    `json:"grantExpires,omitempty"`
	GrantExpired     bool                          `json:"grantExpired,omitempty"`
	GrantExtendable  bool                          `json:"grantExtendable,omitempty"`
	GrantReview      *FrontendGrantExtensionReview `json:"grantReview,omitempty"`
	MappingDirectory string                        `json:"mappingDirectory,omitempty"`
	MappingEditable  bool                          `json:"mappingEditable,omitempty"`
	MappingPhase     string                        `json:"mappingPhase,omitempty"`
	Handoff          *FrontendHandoffStatus        `json:"handoff,omitempty"`
}

type frontendRenewalControl struct {
	binding        string
	profileCurrent func() bool
	// Written under Gateway.mu. The worker only writes phase and never needs that lock.
	stop      context.CancelFunc
	done      chan struct{}
	uncertain bool
	phase     atomic.Uint32
	mapping   atomic.Pointer[frontendPairMappingObservation]
	handoff   atomic.Pointer[frontendRemoteObservation]
	remoteMu  sync.Mutex
	revoked   atomic.Bool
}

type frontendPairMappingObservation struct {
	leaf  [32]byte
	phase string
}

type frontendRemoteObservation struct {
	leaf, phase string
}

// The owner decision fences new sends before it drains a send already in
// progress. Any request that crossed the boundary cannot be taken back.
func (c *frontendRenewalControl) revokeRemote() {
	c.revoked.Store(true)
	c.remoteMu.Lock()
	c.remoteMu.Unlock()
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
	var remote *[32]byte
	if n.pairHandoff != nil {
		remote = &n.pairHandoff.digest
	}
	n.control = &frontendRenewalControl{binding: n.pairControlBinding(remote), profileCurrent: a.siteAuthority}
	if a.finished {
		n.control.phase.Store(pairCompleted)
	}
}

func (n *nativeSharedTLS) pairControlBinding(remote *[32]byte) string {
	a := n.paired
	raw, _ := json.Marshal(struct {
		Enrollment, Plan, Profile [32]byte
		Handoff                   *[32]byte `json:",omitempty"`
		Revision                  uint64
		Routes                    map[string][32]byte
	}{n.digest, a.plan.hash, a.profile.hash, remote, n.revision, n.rules})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (n *nativeSharedTLS) publishPairMapping(ctx context.Context, previous string) {
	s := n.sites[n.pairApex]
	if s.config.Mapping == "" {
		return
	}
	allowed := func() bool {
		info, e := os.Lstat(s.config.Mapping)
		return e == nil && n.pairMappingInfo != nil && os.SameFile(info, n.pairMappingInfo) &&
			info.IsDir() && info.Mode().Perm() == 0700 && n.paired.unchanged(ctx)
	}
	// This worker also owns leaf activation. Bind the mapping receipt to
	// this leaf, because a status read may see the next leaf before mapping.
	s.tls.mu.RLock()
	leaf := s.tls.leaf
	s.tls.mu.RUnlock()
	err := publishNativeACMEPair(ctx, s.config.Mapping, s.config.TLSInput, s.config.Host, previous, s.tls, allowed)
	phase := "refused"
	switch {
	case err == nil:
		phase = "current"
	case err.Error() == "frontend_acme_mapping_durability_unknown":
		phase = "unknown"
	}
	n.control.mapping.Store(&frontendPairMappingObservation{leaf: leaf, phase: phase})
}

// A managed Compose activation belongs to the private application-data
// directory in which it was explicitly enabled, not to its backup bytes.
func (n *nativeSharedTLS) pairActivationAllowed(row *frontendPairRenewalDisk) bool {
	if n.control == nil || row == nil || row.Binding != n.control.binding || !row.Enabled {
		return false
	}
	if n.composeActivationRoot == "" {
		return true
	}
	if row.ComposeActivation == nil {
		return false
	}
	pin, err := readComposeActivationPin(n.composeActivationRoot)
	return err == nil && pin == *row.ComposeActivation
}

func (n *nativeSharedTLS) updatePairWorkerLocked(row *frontendPairRenewalDisk) {
	c := n.control
	if !n.pairActivationAllowed(row) || c.uncertain || c.done != nil || n.ctx.Err() != nil || (!n.paired.orderAllowedAt(time.Now()) && (n.pairHandoff == nil || !n.pairHandoff.catchUp)) || (n.paired.finished && n.sites[n.pairApex].config.Mapping == "" && n.pairHandoff == nil) {
		return
	}
	ctx, stop := context.WithCancel(n.ctx)
	done := make(chan struct{})
	c.stop, c.done = stop, done
	if !n.paired.finished {
		c.phase.Store(pairScheduled)
	}
	n.workers.Add(1)
	go func() {
		defer n.workers.Done()
		defer close(done)
		defer stop()
		site := n.sites[n.pairApex]
		if site.config.Mapping != "" && n.paired.orderAllowedAt(time.Now()) {
			n.publishPairMapping(ctx, n.paired.intent.PreviousFingerprint)
		}
		issuerKnown := true
		var lastRemote time.Time
		updateRemote := func(before string, previousExpiry time.Time, proof *acmeissuer.VerifiedRenewal) {
			if n.pairHandoff == nil {
				return
			}
			c.remoteMu.Lock()
			defer c.remoteMu.Unlock()
			if c.revoked.Load() {
				return
			}
			site.tls.mu.RLock()
			leaf := hex.EncodeToString(site.tls.leaf[:])
			site.tls.mu.RUnlock()
			phase := n.pairHandoff.run(ctx, site.tls, before, previousExpiry, proof, func() bool { return !c.revoked.Load() && n.paired.unchanged(ctx) },
				func() bool { return issuerKnown && n.paired.orderAllowedAt(time.Now()) })
			lastRemote = time.Now()
			c.handoff.Store(&frontendRemoteObservation{leaf, phase})
		}
		updateRemote("", time.Time{}, nil)
		n.paired.afterActivation = func(ctx context.Context, before string, previousExpiry time.Time, proof acmeissuer.VerifiedRenewal) {
			n.publishPairMapping(ctx, before)
			updateRemote(before, previousExpiry, &proof)
		}
		if n.pairHandoff != nil && n.pairHandoff.catchUp {
			// The same worker owns issuer journal state; no concurrent
			// access to the next renewal's authorization or lineage.
			n.paired.beforeWait = func() {
				if time.Since(lastRemote) >= 5*time.Second {
					updateRemote("", time.Time{}, nil)
				}
			}
		}
		defer func() { n.paired.afterActivation, n.paired.beforeWait = nil, nil }()
		changed, err := n.paired.Run(ctx, site.tls)
		issuerKnown = err == nil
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
		// A spent attempt remains read-only. An exact unspent pending token
		// can be used only while issuer and recipient approvals still hold.
		if n.pairHandoff != nil && (err == nil || n.pairHandoff.catchUp) && !c.revoked.Load() {
			tick := time.NewTicker(5 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if c.revoked.Load() {
						return
					}
					updateRemote("", time.Time{}, nil)
				}
			}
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
	if !n.paired.grantExpires.IsZero() {
		until := n.paired.grantExpires
		s.GrantExpires = &until
		s.GrantExpired = !n.paired.orderAllowedAt(time.Now())
	}
	if row != nil {
		s.Revision = row.Revision
		s.Enabled = n.pairActivationAllowed(row)
	}
	leaf := n.sites[n.pairApex].tls
	leaf.mu.RLock()
	activeLeaf := leaf.leaf
	leaf.mu.RUnlock()
	s.ActiveLeafSHA256 = hex.EncodeToString(activeLeaf[:])
	switch {
	case c.uncertain || g.state.WriteBlocked || n.ctx.Err() != nil:
		s.Phase = "unknown"
	case !c.profileCurrent():
		s.Phase = "profile_changed"
	case !s.Enabled:
	case c.phase.Load() == pairCompleted:
		s.Phase = "completed"
	case s.GrantExpired || c.phase.Load() == pairStopped:
		s.Phase = "stopped"
	default:
		s.Phase = "scheduled"
	}
	s.GrantExtendable = g.canExtendComposePairGrantLocked(n, s)
	s.MappingDirectory = n.sites[n.pairApex].config.Mapping
	s.MappingEditable = n.privateIssuer != nil && g.composePair != nil && !g.composePair.unknown && n.control.done == nil && !s.Enabled && s.Phase == "paused"
	if s.MappingDirectory != "" {
		switch {
		case s.Phase == "unknown" || s.Phase == "profile_changed":
			s.MappingPhase = "unknown"
		case !s.Enabled:
			s.MappingPhase = "paused"
		default:
			s.MappingPhase = "pending"
			if seen := c.mapping.Load(); seen != nil && seen.leaf == activeLeaf {
				s.MappingPhase = seen.phase
			}
		}
	}
	if h := n.pairHandoff; h != nil {
		phase := "pending"
		switch {
		case s.Phase == "unknown":
			phase = "unconfirmed"
		case c.revoked.Load():
			phase = "revoked"
		case s.Phase == "profile_changed" || !h.current():
			phase = "unconfirmed"
		case !s.Enabled:
			phase = "paused"
		default:
			if seen := c.handoff.Load(); seen != nil && seen.leaf == s.ActiveLeafSHA256 {
				phase = seen.phase
			}
		}
		s.Handoff = &FrontendHandoffStatus{Label: h.label, Service: h.target, Phase: phase}
		if h.rolling && (h.previous == n.sites[n.pairApex].config.Leaf || n.paired.maxGenerations > 2) {
			s.Handoff.Renewals = 2
		}
	}
	return s
}
func (g *Gateway) SetFrontendPairRenewal(p Principal, d FrontendPairRenewalCommand) (*FrontendPairRenewalStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.frontendTLSOwnerLocked(p); e != nil {
		return nil, e
	}
	switch d.Action {
	case "extend-preview", "extend-confirm", "extend-cancel":
		return g.extendComposePairGrantLocked(p, d)
	}
	if d.Review != "" || d.RenewalDays != 0 || d.Revision == nil || !d.Confirm || (d.Action != "enable" && d.Action != "pause" && d.Action != "revoke-handoff") || !frontendHex(d.Binding, 32) {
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
	enable, revoke := d.Action == "enable", d.Action == "revoke-handoff"
	revoked := n.control.revoked.Load()
	if revoke && current.Handoff == nil {
		return nil, fail("config_conflict")
	}
	if d.ConfirmMapping != (enable && current.MappingDirectory != "") || d.ConfirmHandoff != (enable && current.Handoff != nil && !revoked) {
		return nil, fail("confirmation_required")
	}
	if enable && (current.GrantExpired || current.Phase == "profile_changed" || n.pairHandoff != nil && !revoked && !n.pairHandoff.current()) {
		return nil, fail("config_conflict")
	}
	if revoke && revoked || !revoke && current.Enabled == enable {
		return current, nil
	}
	var activation *composeActivationPin
	if enable && !revoke && n.composeActivationRoot != "" {
		pin, err := readComposeActivationPin(n.composeActivationRoot)
		if err != nil {
			return nil, fail("config_conflict")
		}
		activation = &pin
	} else if revoke && current.Enabled && n.composeActivationRoot != "" {
		// A remote revocation keeps the same local approval, not a new one.
		activation = g.state.FrontendPairRenewal.ComposeActivation
	}
	if revoke {
		n.control.revokeRemote()
		enable, revoked = current.Enabled, true
	} else if !enable {
		n.pausePairWorkerLocked()
	}
	// A durable, revisioned owner decision is saved before acknowledgement.
	// Remote revocation never changes whether this Happy renews its own leaf.
	next := g.state
	// One certificate group can cover both sites while the TLS settings
	// remain at schema 4. This new decision must be restart-readable.
	next.Schema = max(next.Schema, 5)
	next.FrontendPairRenewal = &frontendPairRenewalDisk{Binding: d.Binding, Revision: *d.Revision + 1, Enabled: enable, HandoffRevoked: revoked, ComposeActivation: activation}
	if row := g.state.FrontendPairRenewal; n.privateIssuer != nil && row != nil && row.ComposeMapping != nil && row.ComposeMapping.Enrollment == hex.EncodeToString(n.digest[:]) {
		next.FrontendPairRenewal.ComposeMapping = row.ComposeMapping
	}
	if ext := g.state.FrontendPairRenewal.localGrantExtension(n.pairControlBinding(nil)); ext != "" {
		next.FrontendPairRenewal.GrantExtension = ext
		next.FrontendPairRenewal.GrantScope = n.pairControlBinding(nil)
	}
	if e := g.writer.Save(next); e != nil {
		n.pausePairWorkerLocked()
		n.control.uncertain = true
		return nil, fail("outcome_unknown")
	}
	g.state.Schema = next.Schema
	g.state.FrontendPairRenewal = next.FrontendPairRenewal
	if enable && !revoke {
		n.updatePairWorkerLocked(next.FrontendPairRenewal)
	}
	return g.pairRenewalStatusLocked(), nil
}

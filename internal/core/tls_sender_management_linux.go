//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"happy.local/happy/internal/managementorigin"
)

type managedSenderSelection struct {
	Revision uint64   `json:"revision"`
	Identity string   `json:"identity"`
	Pair     string   `json:"pair"`
	Epoch    string   `json:"epoch"`
	Pending  string   `json:"pendingIdentity,omitempty"`
	Previous string   `json:"previousLeaf,omitempty"`
	Retired  []string `json:"retiredGrants,omitempty"`
}
type managedSenderInvitation struct {
	Version    int    `json:"version"`
	Endpoint   string `json:"endpoint"`
	Bind       string `json:"bind"`
	SiteOrigin string `json:"siteOrigin"`
	Previous   string `json:"previousLeaf"`
	Peer       string `json:"peerFingerprint"`
	CAPEM      string `json:"receiverCAPEM"`
	Grant      string `json:"grant"`
	Expires    string `json:"expires"`
	Label      string `json:"label"`
}
type managedSenderReview struct {
	owner            *principalAuthority
	token            string
	until            time.Time
	binding          string
	decisionRevision uint64
	v                managedSenderInvitation
}
type managedTLSSender struct {
	dir       string
	root      *os.Root
	state     managedSenderSelection
	plan      *managedSenderReview
	uncertain bool
	epoch     string
}

func (g *Gateway) ConfigureManagedTLSSender(data string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.configureManagedTLSSenderLocked(data)
}

func (g *Gateway) configureManagedTLSSenderLocked(data string) {
	n := g.nativeSharedTLS
	if g.closed || g.managedTLSSender != nil || g.state.Identity == nil || g.state.WriteBlocked || n == nil || n.paired == nil || n.paired.maxGenerations < 2 || n.pairHandoff != nil || n.control == nil {
		return
	}
	full, err := filepath.Abs(data)
	if err != nil {
		return
	}
	parent, err := openLocalPrivateInputRoot(full)
	if err != nil {
		return
	}
	defer parent.Close()
	const name = "tls-peer-sender"
	if err := parent.Mkdir(name, 0700); err == nil {
		if syncOwnedDNSDir(parent) != nil {
			return
		}
	} else if !errors.Is(err, os.ErrExist) {
		return
	}
	dir := filepath.Join(full, name)
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		return
	}
	c := &managedTLSSender{dir: dir, root: root, epoch: g.state.Identity.Epoch()}
	g.managedTLSSender = c
	raw, err := localRead(root, "selection.json", 16<<10)
	if err != nil {
		c.uncertain = true
		return
	}
	if raw == nil {
		return
	}
	defer clear(raw)
	if strictObject(raw, map[string]bool{"revision": true, "identity": true, "pair": true, "epoch": true, "pendingIdentity": true, "previousLeaf": true, "retiredGrants": true}, &c.state) != nil || c.state.Revision == 0 ||
		c.state.Revision > pairRenewalMaxRevision || !frontendHex(c.state.Identity, 24) || c.state.Pair != "" && !frontendHex(c.state.Pair, 24) || c.state.Epoch != c.epoch || !c.state.validReplacementHistory() {
		c.uncertain = true
		return
	}
	if c.state.Pair == "" {
		return
	}
	if n.control.done != nil {
		c.uncertain = true
		return
	}
	h, err := g.pinManagedSender(c.state.Pair, c.state.Previous, c, false)
	if err != nil {
		// Do not discard a selected or potentially spent pairing. Leave local
		// management online but refuse writes until the persisted input is recovered.
		c.uncertain = true
		return
	}
	n.pairHandoff = h
	n.initPairControl()
	if d := g.state.FrontendPairRenewal; d != nil && d.Binding == n.control.binding {
		n.control.revoked.Store(d.HandoffRevoked)
		if d.Enabled {
			n.updatePairWorkerLocked(d)
		}
	}
}
func (g *Gateway) closeManagedTLSSenderLocked() {
	if s := g.managedTLSSender; s != nil {
		s.root.Close()
	}
}

func (g *Gateway) managedSenderForbidden(addr string) bool {
	n := g.nativeSharedTLS
	if n.privateIssuer != nil && !managedComposeHandoffPeer(g.managementNetwork, addr) {
		return true
	}
	if addr == n.listen || addr == net.JoinHostPort(g.managementHost, strconv.Itoa(g.managementPort)) || addr == n.paired.intent.Address || addr == n.paired.dnsAddress {
		return true
	}
	for _, spec := range g.state.Services {
		if spec.Listen == addr || spec.Target == addr {
			return true
		}
	}
	return false
}

// The ordinary container does not authorize a WAN target, the host bridge
// gateway, or the sender itself. The peer also needs an independently issued
// transport identity, exact fingerprint, live public leaf and owner approval.
func composeHandoffPeerAllowed(n netip.Prefix, socket string, local []netip.Addr) bool {
	if private, ok := PrivateNetworkPrefix(n.String()); !ok || private != n || !handoffBind(socket) {
		return false
	}
	a, err := netip.ParseAddrPort(socket)
	if err != nil || !n.Contains(a.Addr()) || slices.Contains(local, a.Addr()) {
		return false
	}
	baseAddr, destAddr := n.Addr().As4(), a.Addr().As4()
	base, dest := binary.BigEndian.Uint32(baseAddr[:]), binary.BigEndian.Uint32(destAddr[:])
	broadcast := base | (uint32(1)<<uint(32-n.Bits()) - 1)
	if dest <= base+1 || dest == broadcast {
		return false
	}
	return slices.ContainsFunc(local, n.Contains)
}

func (s managedSenderSelection) validReplacementHistory() bool {
	if s.Pending != "" && (s.Pair == "" || s.Pending == s.Identity || !frontendHex(s.Pending, 24)) || s.Previous != "" && (s.Pair == "" || !frontendHex(s.Previous, 32)) || len(s.Retired) > 128 {
		return false
	}
	seen := make(map[string]bool, len(s.Retired))
	for _, hash := range s.Retired {
		if !frontendHex(hash, 32) || seen[hash] {
			return false
		}
		seen[hash] = true
	}
	return true
}

func (s managedSenderSelection) offeredIdentity() string {
	if s.Pending != "" {
		return s.Pending
	}
	return s.Identity
}

// A new recipient must independently authorize the leaf currently served
// by both installations. Reconstruction may load an earlier pairing, but
// only at a predecessor from this exact, already verified local lineage.
func (a *OwnedDNS01Renewal) managedHandoffAnchor(initial, leaf string, fresh bool) bool {
	if !frontendHex(leaf, 32) {
		return false
	}
	if fresh {
		return leaf == a.intent.PreviousFingerprint
	}
	if leaf == initial || leaf == a.intent.PreviousFingerprint {
		return true
	}
	for _, j := range a.past {
		if len(j.records) == a.recordCount() && j.records[len(j.records)-1].Fingerprint == leaf {
			return true
		}
	}
	return false
}

func (g *Gateway) pinManagedSender(id, previous string, c *managedTLSSender, liveIdentity bool) (*enrolledRenewalHandoff, error) {
	n := g.nativeSharedTLS
	q := n.sites[n.pairApex].config
	if previous == "" { // Selection made before replacement was introduced.
		previous = q.Leaf
	}
	if !n.paired.managedHandoffAnchor(q.Leaf, previous, liveIdentity) {
		return nil, fail("tls_handoff_configuration")
	}
	h, err := readRenewalHandoff(filepath.Join(c.dir, id, "profile.json"), previous, q.Host, true, g.managedSenderForbidden, liveIdentity)
	if err == nil && n.privateIssuer != nil {
		network := g.managementNetwork
		h.catchUp = true
		h.peerCurrent = func(addr string) bool { return managedComposeHandoffPeer(network, addr) }
	}
	return h, err
}

func managedSenderGrantHash(grant string) string {
	sum := sha256.Sum256([]byte(grant))
	return hex.EncodeToString(sum[:])
}

func (g *Gateway) canReviewManagedSender(c *managedTLSSender, d *FrontendPairRenewalStatus) bool {
	n := g.nativeSharedTLS
	if c.state.Identity == "" || d == nil || d.Enabled || n.control.done != nil || n.control.uncertain || n.paired.finished || !n.pinnedRules(g) || !n.paired.unchanged(n.ctx) {
		return false
	}
	if c.state.Pair == "" {
		return n.pairHandoff == nil
	}
	return n.pairHandoff != nil && n.control.revoked.Load() && len(c.state.Retired) < 128
}

func activeManagedGrant(h *enrolledRenewalHandoff) (string, error) {
	raw, err := readLocalPrivateInput(h.path, 16<<10)
	defer clear(raw)
	var p handoffProfile
	if err != nil || sha256.Sum256(raw) != h.digest || json.Unmarshal(raw, &p) != nil || !frontendHex(p.Grant, 32) {
		return "", fail("tls_handoff_configuration")
	}
	return managedSenderGrantHash(p.Grant), nil
}
func (c *managedTLSSender) save(s managedSenderSelection) error {
	raw, _ := json.Marshal(s)
	temp := ".selection-" + NewID()
	defer c.root.Remove(temp)
	if writeManagedReceiverFile(c.root, temp, raw) != nil {
		return fail("storage_failed")
	}
	if c.root.Rename(temp, "selection.json") != nil || syncOwnedDNSDir(c.root) != nil {
		c.uncertain = true
		return fail("outcome_unknown")
	}
	c.state = s
	return nil
}
func (g *Gateway) managedSenderStatus() ManagedTLSSenderStatus {
	if g.managedTLSSender == nil {
		return ManagedTLSSenderStatus{Phase: "unsupported"}
	}
	c := g.managedTLSSender
	n := g.nativeSharedTLS
	out := ManagedTLSSenderStatus{Phase: "idle", Revision: c.state.Revision, Service: n.pairApex}
	switch {
	case c.uncertain || c.epoch != g.state.Identity.Epoch():
		out.Phase = "unavailable"
	case c.state.Pair != "":
		out.Phase = "paired"
		if g.canReviewManagedSender(c, g.pairRenewalStatusLocked()) {
			out.Phase = "replace"
			if c.state.Pending != "" {
				out.Phase = "replace-ready"
			}
		}
	case c.state.Identity != "":
		out.Phase = "ready"
	}
	return out
}
func (g *Gateway) ReadManagedTLSSender(p Principal) (ManagedTLSSenderStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.frontendTLSOwnerLocked(p); err != nil {
		return ManagedTLSSenderStatus{}, err
	}
	return g.managedSenderStatus(), nil
}

func (g *Gateway) ManageTLSSender(ctx context.Context, p Principal, in ManagedTLSSenderRequest) (ManagedTLSSenderReply, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var r ManagedTLSSenderReply
	if err := g.frontendTLSOwnerLocked(p); err != nil {
		return r, err
	}
	n, c := g.nativeSharedTLS, g.managedTLSSender
	if g.closed || c == nil || c.uncertain || c.epoch != g.state.Identity.Epoch() || n == nil || n.ctx.Err() != nil || ctx == nil || ctx.Err() != nil {
		return r, fail("recovery_required")
	}
	if in.Revision == nil || *in.Revision != c.state.Revision || *in.Revision >= pairRenewalMaxRevision {
		return r, fail("config_conflict")
	}
	decision := g.pairRenewalStatusLocked()
	switch in.Action {
	case "generate", "rotate":
		rotate := in.Action == "rotate"
		if !in.Confirm || in.Invitation != "" || in.Review != "" ||
			(!rotate && c.state.Identity != "") || (rotate && (c.state.Pair == "" || c.state.Pending != "" || !g.canReviewManagedSender(c, decision))) {
			return r, fail("confirmation_required")
		}
		id := NewID()
		if c.root.Mkdir(id, 0700) != nil {
			return r, fail("storage_failed")
		}
		root, err := openLocalPrivateInputRoot(filepath.Join(c.dir, id))
		if err != nil {
			return r, fail("storage_failed")
		}
		defer root.Close()
		ca, identity, err := createManagedTransportIdentity(nil, time.Now().Add(31*24*time.Hour))
		defer clear(identity)
		if err != nil || writeManagedReceiverFile(root, "ca.pem", ca) != nil || writeManagedReceiverFile(root, "identity.json", identity) != nil || syncOwnedDNSDir(root) != nil || syncOwnedDNSDir(c.root) != nil {
			return r, fail("storage_failed")
		}
		next := c.state
		next.Revision++
		next.Epoch = c.epoch
		if rotate {
			next.Pending = id
		} else {
			next.Identity = id
		}
		c.plan = nil
		if err := c.save(next); err != nil {
			return r, err
		}
	case "export":
		if !in.Confirm || in.Invitation != "" || in.Review != "" || c.state.Identity == "" {
			return r, fail("confirmation_required")
		}
		dir := filepath.Join(c.dir, c.state.offeredIdentity())
		ca, err := readLocalPrivateInput(filepath.Join(dir, "ca.pem"), 16<<10)
		raw, e := readLocalPrivateInput(filepath.Join(dir, "identity.json"), handoffLimit)
		defer clear(raw)
		var cfg struct {
			Certificate string `json:"certificatePEM"`
		}
		if err != nil || e != nil || json.Unmarshal(raw, &cfg) != nil {
			return r, fail("tls_handoff_configuration")
		}
		chain, err := parsePublicCertificates([]byte(cfg.Certificate))
		if err != nil || len(chain) < 1 {
			return r, fail("tls_handoff_configuration")
		}
		r.PublicCA, r.PublicCertificate = string(ca), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[0].Raw}))
	case "preview":
		if in.Confirm || in.Review != "" || !g.canReviewManagedSender(c, decision) {
			return r, fail("config_conflict")
		}
		v, err := g.parseManagedSenderInvite(in.Invitation, decision.ActiveLeafSHA256)
		if err != nil {
			return r, err
		}
		hash := managedSenderGrantHash(v.Grant)
		if slices.Contains(c.state.Retired, hash) {
			return r, fail("tls_handoff_configuration")
		}
		if n.pairHandoff != nil {
			old, e := activeManagedGrant(n.pairHandoff)
			if e != nil || old == hash {
				return r, fail("tls_handoff_configuration")
			}
		}
		k := &managedSenderReview{p.authority, NewID(), time.Now().Add(3 * time.Minute), decision.Binding, decision.Revision, v}
		c.plan = k
		r.Review = k.token
		r.Status = ManagedTLSSenderStatus{"review", c.state.Revision, v.SiteOrigin, v.Endpoint, v.Peer, v.Previous, v.Expires}
		return r, nil
	case "pair":
		k := c.plan
		if !in.Confirm || in.Invitation != "" || k == nil || in.Review != k.token || k.owner != p.authority || !time.Now().Before(k.until) || !g.canReviewManagedSender(c, decision) ||
			decision.Binding != k.binding || decision.Revision != k.decisionRevision || decision.ActiveLeafSHA256 != k.v.Previous {
			return r, fail("config_conflict")
		}
		c.plan = nil
		if g.managedSenderForbidden(k.v.Bind) {
			return r, fail("tls_handoff_configuration")
		}
		id, err := c.storePair(ctx, k.v, g.managedSenderForbidden)
		if err != nil {
			return r, err
		}
		if end, e := time.Parse(time.RFC3339, k.v.Expires); e != nil || !time.Now().Before(end) || !time.Now().Before(k.until) || ctx.Err() != nil || !n.paired.unchanged(n.ctx) {
			return r, fail("config_conflict")
		}
		h, err := g.pinManagedSender(id, k.v.Previous, c, true)
		if err != nil {
			return r, err
		}
		next := c.state
		next.Revision++
		next.Pair = id
		next.Previous = k.v.Previous
		next.Identity, next.Pending = next.offeredIdentity(), ""
		if n.pairHandoff != nil {
			old, e := activeManagedGrant(n.pairHandoff)
			if e != nil {
				return r, e
			}
			next.Retired = append(slices.Clone(next.Retired), old)
		}
		if !next.validReplacementHistory() {
			return r, fail("tls_handoff_configuration")
		}
		if err := c.save(next); err != nil {
			return r, err
		}
		n.pairHandoff = h
		n.initPairControl() // Do not carry forward a decision for a different pairing.
	default:
		return r, fail("invalid_input")
	}
	r.Status = g.managedSenderStatus()
	return r, nil
}

func (g *Gateway) parseManagedSenderInvite(raw, live string) (managedSenderInvitation, error) {
	bad := fail("tls_handoff_configuration")
	var q managedSenderInvitation
	keys := map[string]bool{"version": true, "endpoint": true, "bind": true, "siteOrigin": true, "previousLeaf": true, "peerFingerprint": true, "receiverCAPEM": true, "grant": true, "expires": true, "label": true}
	if len(raw) == 0 || len(raw) > 16<<10 || strictObject([]byte(raw), keys, &q) != nil {
		return q, bad
	}
	u, err := managementorigin.Parse(q.SiteOrigin)
	n := g.nativeSharedTLS
	site := n.sites[n.pairApex]
	exp, expErr := time.Parse(time.RFC3339, q.Expires)
	ca, caErr := parsePublicCertificates([]byte(q.CAPEM))
	if err != nil || u.Hostname() != n.pairApex || !handoffBind(q.Bind) || q.Endpoint != "https://"+q.Bind || g.managedSenderForbidden(q.Bind) ||
		q.Version != 3 || q.Previous != live || !n.paired.managedHandoffAnchor(site.config.Leaf, q.Previous, true) || !frontendHex(q.Peer, 32) || q.Peer == live ||
		!frontendHex(q.Grant, 32) || !validHandoffLabel(q.Label) || expErr != nil || !exp.After(time.Now()) || exp.After(time.Now().Add(31*24*time.Hour)) || caErr != nil || len(ca) != 1 || !ca[0].IsCA {
		return q, bad
	}
	return q, nil
}

func (c *managedTLSSender) storePair(parent context.Context, v managedSenderInvitation, forbidden func(string) bool) (string, error) {
	bad := fail("storage_failed")
	id := NewID()
	if c.root.Mkdir(id, 0700) != nil {
		return "", bad
	}
	dir := filepath.Join(c.dir, id)
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		return "", bad
	}
	defer root.Close()
	if root.Mkdir("guard", 0700) != nil {
		return "", bad
	}
	cfg := handoffProfile{Version: 3, Endpoint: v.Endpoint, Bind: v.Bind, Transport: filepath.Join(c.dir, c.state.offeredIdentity(), "identity.json"), PeerCA: filepath.Join(dir, "ca.pem"),
		PeerFingerprint: v.Peer, SiteOrigin: v.SiteOrigin, Previous: v.Previous, GuardDirectory: filepath.Join(dir, "guard"), Grant: v.Grant, Expires: v.Expires, Label: v.Label}
	raw, _ := json.Marshal(cfg)
	defer clear(raw)
	if writeManagedReceiverFile(root, "profile.json", raw) != nil || writeManagedReceiverFile(root, "ca.pem", []byte(v.CAPEM)) != nil || syncOwnedDNSDir(root) != nil || syncOwnedDNSDir(c.root) != nil {
		return "", bad
	}
	s, err := openHandoff(filepath.Join(dir, "profile.json"), false)
	if err != nil {
		return "", err
	}
	defer s.guard.Close()
	s.peerCurrent = func(addr string) bool { return !forbidden(addr) }
	// Pairing observes only. This random digest is never staged or stored as
	// an attempted certificate and cannot satisfy a previous live receipt.
	s.generation = 1
	s.cfg.Next = NewID() + NewID()[:16]
	client, cancelClient := s.client()
	defer cancelClient()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	receipt, err := s.request(ctx, client, nil)
	if err != nil || (receipt.Phase != "ready" && receipt.Phase != "awaiting-window") {
		return "", fail("tls_handoff_peer_unconfirmed")
	}
	return id, nil
}

//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"

	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/server"
)

// This private adapter is for explicit new named mode only. Its caller
// must give it exclusive lifecycle ownership of the two private workers.
// No legacy profile, listener or HTTP route opts into it automatically.
type namedManagedFRPRelayPair struct {
	mu         sync.Mutex
	workers    [2]*managedFRPVisitor
	profiles   [2]*server.FRPVisitorProfile
	binding    string
	routeHosts [2]string
	retire     *frpingress.RetirementController
	closed     bool
}

var errNamedRelayBinding = errors.New("frp_named_relay_binding_unavailable")

func namedRelayCertificate(pemText string) (*x509.Certificate, error) {
	block, tail := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(tail)) != 0 {
		return nil, errNamedRelayBinding
	}
	return x509.ParseCertificate(block.Bytes)
}

func checkNamedManagedPair(ctx context.Context, binding frpingress.PairBinding, a, b *managedFRPVisitor) (*namedManagedFRPRelayPair, error) {
	if ctx.Err() != nil || a == nil || b == nil || a == b {
		return nil, errNamedRelayBinding
	}
	digest, err := binding.Fingerprint()
	if err != nil {
		return nil, err
	}
	m := &namedManagedFRPRelayPair{
		workers: [2]*managedFRPVisitor{a, b}, binding: digest,
		routeHosts: [2]string{binding.Services[0].Route.Host, binding.Services[1].Route.Host},
	}
	var roots [2]*x509.Certificate
	for i, w := range m.workers {
		w.mu.Lock()
		p := w.profile
		// The existing one-service worker uses its built-in STCP service name.
		// Don't project an old two-service profile into two independent workers.
		if w.ctx == nil || w.ctx.Err() != nil || w.closeDone != nil || w.role != "relay" || p == nil || p.ServiceName != "" || p.SecondServiceName != "" || p.SecondServiceSecret != "" ||
			!frpLocalDigest.MatchString(p.Token) || !frpLocalDigest.MatchString(p.VisitorSecret) || p.Token == p.VisitorSecret ||
			p.RelayPort < 1024 || p.RelayPort > 65535 || p.RelayIP != "127.0.0.1" ||
			binding.Services[i].Route.Backend != netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(p.RelayPort)) {
			w.mu.Unlock()
			return nil, errNamedRelayBinding
		}
		m.profiles[i] = p
		w.mu.Unlock()
		leaf, e := namedRelayCertificate(p.Certificate)
		if e != nil {
			return nil, errNamedRelayBinding
		}
		exactName := false
		for _, name := range leaf.DNSNames {
			exactName = exactName || name == binding.Services[i].Route.Host
		}
		if !exactName {
			return nil, errNamedRelayBinding
		}
		roots[i], e = namedRelayCertificate(p.CA)
		if e != nil || !roots[i].IsCA || leaf.CheckSignatureFrom(roots[i]) != nil {
			return nil, errNamedRelayBinding
		}
	}
	if bytes.Equal(roots[0].Raw, roots[1].Raw) || relaySharesKey(m.profiles[0], m.profiles[1]) {
		return nil, errNamedRelayBinding
	}
	return m, nil
}

func openNamedManagedFRPRelayPair(ctx context.Context, root *os.Root, binding frpingress.PairBinding, a, b *managedFRPVisitor) (*namedManagedFRPRelayPair, error) {
	m, err := checkNamedManagedPair(ctx, binding, a, b)
	if err != nil {
		return nil, err
	}
	m.retire, err = frpingress.Open(ctx, root, binding, m)
	if err != nil {
		return nil, err
	}
	_, _, revoked := m.retire.Snapshot()
	for i, w := range m.workers {
		if !revoked[i] {
			continue
		}
		w.mu.Lock()
		active := w.active != nil
		w.mu.Unlock()
		// Don't accept an already-running worker for a durable tombstone.
		if active {
			_ = m.retire.Close()
			return nil, errNamedRelayBinding
		}
	}
	return m, nil
}

// ObserveNamed reports child run identity, not end-to-end reachability.
// The production completeness proof is a separate owned protocol test.
func (m *namedManagedFRPRelayPair) ObserveNamed(ctx context.Context) (frpingress.NamedObservation, error) {
	if ctx.Err() != nil {
		return frpingress.NamedObservation{}, ctx.Err()
	}
	out := frpingress.NamedObservation{Binding: m.binding}
	for i, w := range m.workers {
		w.mu.Lock()
		if w.profile != m.profiles[i] || w.closeDone != nil || w.ctx.Err() != nil {
			w.mu.Unlock()
			return frpingress.NamedObservation{}, errNamedRelayBinding
		}
		if w.active != nil && w.state == "running" {
			out.Runs[i] = w.active.id
		}
		w.mu.Unlock()
	}
	return out, nil
}
func (m *namedManagedFRPRelayPair) StopExactNamed(ctx context.Context, slot frpingress.Slot, id [32]byte) error {
	if slot > frpingress.Secondary || id == ([32]byte{}) || ctx.Err() != nil {
		return errNamedRelayBinding
	}
	w := m.workers[slot]
	w.mu.Lock()
	revision := w.revision
	pinned := w.profile == m.profiles[slot]
	w.mu.Unlock()
	if !pinned {
		return errNamedRelayBinding
	}
	_, err := w.changeOwnedRun(ctx, server.FRPVisitorCommand{Action: "stop", Confirm: true, Revision: revision}, id)
	return err
}

func (m *namedManagedFRPRelayPair) Serve(ctx context.Context, accepted net.Conn) {
	m.retire.Serve(ctx, accepted)
}
func (m *namedManagedFRPRelayPair) Retire(ctx context.Context, review frpingress.RetirementReview) (frpingress.RetirementReceipt, error) {
	return m.retireWhileListening(ctx, review, ctx)
}

func (m *namedManagedFRPRelayPair) retireWhileListening(ctx context.Context, review frpingress.RetirementReview, listener context.Context) (frpingress.RetirementReceipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return frpingress.RetirementReceipt{}, errNamedRelayBinding
	}
	return m.retire.RetireWhileListening(ctx, review, listener)
}

// start is explicit for a retained opted-in worker; no implicit boot start.
// The owner integration is responsible for authorizing this operation.
func (m *namedManagedFRPRelayPair) start(ctx context.Context, slot frpingress.Slot, version uint64, revision string) (server.FRPVisitorView, error) {
	return m.startWhileListening(ctx, slot, version, revision, ctx)
}

func (m *namedManagedFRPRelayPair) startWhileListening(ctx context.Context, slot frpingress.Slot, version uint64, revision string, listener context.Context) (server.FRPVisitorView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || ctx.Err() != nil || listener == nil || listener.Err() != nil || slot > frpingress.Secondary {
		return server.FRPVisitorView{}, errNamedRelayBinding
	}
	if !m.retire.AllowsStart(slot, version) {
		return server.FRPVisitorView{}, errNamedRelayBinding
	}
	w := m.workers[slot]
	w.mu.Lock()
	pinned := w.profile == m.profiles[slot]
	w.mu.Unlock()
	if !pinned || ctx.Err() != nil || listener.Err() != nil {
		return server.FRPVisitorView{}, errNamedRelayBinding
	}
	return w.Change(server.FRPVisitorCommand{Action: "start", Confirm: true, Revision: revision})
}

// The listener owner must already have stopped delivery and joined Serve
// calls. Closing this adapter does not restart workers or revise storage.
func (m *namedManagedFRPRelayPair) close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return m.retire.Close()
}

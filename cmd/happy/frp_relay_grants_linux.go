//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os"
	"sync"
	"syscall"

	"happy.local/happy/internal/server"
)

const secondFRPRelayFile = "frp-relay-secondary-v1.json"
const frpRelayRetirementFile = "frp-relay-retired-v1.json"
const frpRelayRetirementLimit = 512
const frpRelayRetirementBytes = 40 << 10

type relayRetirement struct {
	Version int             `json:"version"`
	Retired map[string]bool `json:"retired"`
	Slots   [2]bool         `json:"slots"`
}

type managedFRPRelayPair struct {
	mu      sync.Mutex
	root    *os.Root
	workers [2]*managedFRPVisitor
	record  relayRetirement
}

type pairedManagedFRPRelay struct {
	pair   *managedFRPRelayPair
	worker *managedFRPVisitor
	slot   int
}

func openManagedFRPRelayPair(ctx context.Context, data, binary, digest string, managementPort int) (*pairedManagedFRPRelay, *pairedManagedFRPRelay, error) {
	a, err := openManagedFRPRelay(ctx, data, binary, digest, managementPort)
	if err != nil {
		return nil, nil, err
	}
	b, err := openManagedFRPClientRole(ctx, data, binary, digest, "relay", secondFRPRelayFile, managementPort)
	if err != nil {
		a.Close()
		return nil, nil, err
	}
	record, err := readRelayRetirement(a.root)
	if err != nil {
		a.Close()
		b.Close()
		return nil, nil, err
	}
	pair := &managedFRPRelayPair{root: a.root, workers: [2]*managedFRPVisitor{a, b}, record: record}
	return &pairedManagedFRPRelay{pair, a, 0}, &pairedManagedFRPRelay{pair, b, 1}, nil
}

func relayKeyFingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func (r relayRetirement) rejects(p *server.FRPVisitorProfile) bool {
	if p == nil {
		return false
	}
	for _, key := range relayProfileKeys(p) {
		if key != "" && r.Retired[relayKeyFingerprint(key)] {
			return true
		}
	}
	return false
}

func readRelayRetirement(root *os.Root) (relayRetirement, error) {
	initial := relayRetirement{Version: 1, Retired: map[string]bool{}}
	f, err := root.OpenFile(frpRelayRetirementFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return initial, nil
	}
	if err != nil {
		return initial, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > frpRelayRetirementBytes {
		return initial, errors.New("frp_visitor_storage_failed")
	}
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(meta.Uid) != os.Geteuid() || meta.Nlink != 1 {
		return initial, errors.New("frp_visitor_storage_failed")
	}
	raw, err := io.ReadAll(io.LimitReader(f, frpRelayRetirementBytes+1))
	if err != nil || len(raw) > frpRelayRetirementBytes {
		return initial, errors.New("frp_visitor_storage_failed")
	}
	var record relayRetirement
	// Treat ambiguous names and duplicate members as corruption. An
	// unavailable retirement ledger must never reopen a previously revoked relay.
	if jsonv2.Unmarshal(raw, &record, jsonv2.RejectUnknownMembers(true)) != nil || record.Version != 1 || record.Retired == nil || len(record.Retired) > frpRelayRetirementLimit {
		return initial, errors.New("frp_visitor_storage_failed")
	}
	for key, retired := range record.Retired {
		if !retired || !frpLocalDigest.MatchString(key) {
			return initial, errors.New("frp_visitor_storage_failed")
		}
	}
	return record, nil
}

func (m *managedFRPRelayPair) persist(record relayRetirement) (publicationAttempted bool, err error) {
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > frpRelayRetirementBytes {
		return false, errors.New("frp_visitor_storage_failed")
	}
	dir, err := m.root.Open(".")
	if err != nil {
		return false, err
	}
	defer dir.Close()
	name := ".frp-retirement-" + visitorRevision()
	f, err := m.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false, err
	}
	defer m.root.Remove(name)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err = m.root.Rename(name, frpRelayRetirementFile); err != nil {
		return true, err
	}
	return true, dir.Sync()
}

func relayWorkerProfile(m *managedFRPVisitor) *server.FRPVisitorProfile {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.profile
}

func (m *pairedManagedFRPRelay) view() server.FRPVisitorView {
	v := m.worker.View()
	p := relayWorkerProfile(m.worker)
	if m.pair.record.rejects(p) || p == nil && m.pair.record.Slots[m.slot] {
		v.State = "revoked"
	}
	return v
}

func (m *pairedManagedFRPRelay) View() server.FRPVisitorView {
	m.pair.mu.Lock()
	defer m.pair.mu.Unlock()
	return m.view()
}

func relayProfileKeys(p *server.FRPVisitorProfile) [3]string {
	if p == nil {
		return [3]string{}
	}
	return [3]string{p.Token, p.VisitorSecret, p.SecondServiceSecret}
}

func relaySharesKey(a, b *server.FRPVisitorProfile) bool {
	for _, x := range relayProfileKeys(a) {
		for _, y := range relayProfileKeys(b) {
			if x != "" && x == y {
				return true
			}
		}
	}
	return false
}

func (m *pairedManagedFRPRelay) Change(c server.FRPVisitorCommand) (server.FRPVisitorView, error) {
	pair := m.pair
	pair.mu.Lock()
	defer pair.mu.Unlock()
	cur := m.view()
	fail := func(code string) (server.FRPVisitorView, error) { return cur, errors.New(code) }
	if !c.Confirm || c.Revision != cur.Revision {
		return fail("frp_visitor_conflict")
	}
	profile := relayWorkerProfile(m.worker)
	other := relayWorkerProfile(pair.workers[1-m.slot])
	switch c.Action {
	case "save", "start":
		p := profile
		if c.Action == "save" {
			p = &c.Profile
		}
		if pair.record.rejects(p) {
			return fail("frp_visitor_retired_key")
		}
		// Always leave room to retire credentials in BOTH slots.
		if p != nil && len(pair.record.Retired)+6 > frpRelayRetirementLimit {
			return fail("frp_visitor_retirement_limit")
		}
		if p != nil && other != nil && !pair.record.rejects(other) {
			if p.RelayIP == other.RelayIP && p.RelayPort == other.RelayPort {
				return fail("frp_visitor_port_in_use")
			}
			if relaySharesKey(p, other) {
				return fail("frp_visitor_invalid")
			}
		}
	case "revoke":
		if profile == nil {
			return fail("frp_visitor_unconfigured")
		}
		fingerprints := make(map[string]bool, len(pair.record.Retired)+2)
		for k := range pair.record.Retired {
			fingerprints[k] = true
		}
		for _, key := range relayProfileKeys(profile) {
			if key != "" {
				fingerprints[relayKeyFingerprint(key)] = true
			}
		}
		if len(fingerprints) > frpRelayRetirementLimit {
			return fail("frp_visitor_retirement_limit")
		}
		record := pair.record
		record.Retired = fingerprints
		record.Slots[m.slot] = true
		// Match the managed worker's lifecycle fence before publishing any
		// retirement. Serialize this check and the write with worker.Close.
		m.worker.mu.Lock()
		if m.worker.closeDone != nil || m.worker.ctx.Err() != nil {
			m.worker.mu.Unlock()
			return fail("frp_visitor_unavailable")
		}
		publicationAttempted, err := pair.persist(record)
		m.worker.mu.Unlock()
		if err != nil && !publicationAttempted {
			// The prior durable grant is unchanged; neither advertise retirement
			// nor disrupt the active relay until a write can actually be attempted.
			return cur, errors.New("frp_visitor_storage_failed")
		}
		// Even if a write is uncertain, deny this profile in-process and stop
		// its worker before replying. Only a durable write counts as success.
		pair.record = record
		m.worker.stopRelayForRetirement()
		if err != nil {
			return m.view(), errors.New("frp_visitor_storage_failed")
		}
		// Drop persisted credentials once the retirement is durable. If this
		// cleanup fails, reopening still masks the old profile and denies start.
		_, err = m.worker.Change(server.FRPVisitorCommand{Action: "clear", Confirm: true, Revision: m.worker.View().Revision})
		return m.view(), err
	}
	out, err := m.worker.Change(c)
	if c.Action == "stop" && err == nil {
		// Keep the receipt from the worker, not a replacement from View.
		// Retirement cannot interleave under the pair lock.
		if cur.State == "revoked" {
			return server.FRPVisitorView{}, errors.New("frp_visitor_stop_unconfirmed")
		}
		return out, nil
	}
	return m.view(), err
}

func (m *managedFRPVisitor) stopRelayForRetirement() {
	m.mu.Lock()
	run := m.active
	m.revision = visitorRevision()
	if run != nil {
		m.state = "stopping"
		run.cancel()
	}
	m.mu.Unlock()
	if run != nil {
		<-run.done
	}
}

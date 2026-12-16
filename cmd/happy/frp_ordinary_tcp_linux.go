//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/server"
)

var errOrdinaryTCPConflict = errors.New("frp_ordinary_conflict")
var errOrdinaryTCPProfile = errors.New("frp_ordinary_profile_invalid")
var errOrdinaryTCPStop = errors.New("frp_ordinary_stop_unconfirmed")
var ordinaryTCPID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,23}$`)

type ordinaryTCPService struct {
	ID          string `json:"id"`
	RelayPort   int    `json:"relayPort"`
	TargetPort  int    `json:"targetPort"`
	Credentials string `json:"credentials"`
}

type ordinaryTCPProfile struct {
	Version     int                  `json:"version"`
	Namespace   string               `json:"namespace"`
	ControlPort int                  `json:"controlPort"`
	Services    []ordinaryTCPService `json:"services"`
}

// Only a native operator provisions the file. Still reject duplicate keys
// rather than allowing a different reviewed port or path to silently win.
func exactOrdinaryObject(raw []byte, out any, fields ...string) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return errOrdinaryTCPProfile
	}
	seen := map[string]bool{}
	for d.More() {
		token, e := d.Token()
		field, ok := token.(string)
		if e != nil || !ok || seen[field] || !slices.Contains(fields, field) {
			return errOrdinaryTCPProfile
		}
		seen[field] = true
		var value json.RawMessage
		if err = d.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errOrdinaryTCPProfile
		}
	}
	if token, err = d.Token(); err != nil || token != json.Delim('}') || len(seen) != len(fields) || d.Decode(new(any)) != io.EOF {
		return errOrdinaryTCPProfile
	}
	return json.Unmarshal(raw, out)
}

func (s *ordinaryTCPService) UnmarshalJSON(raw []byte) error {
	type plain ordinaryTCPService
	return exactOrdinaryObject(raw, (*plain)(s), "id", "relayPort", "targetPort", "credentials")
}

func parseOrdinaryTCPProfile(raw []byte, reserved []int) (ordinaryTCPProfile, error) {
	var p ordinaryTCPProfile
	if exactOrdinaryObject(raw, &p, "version", "namespace", "controlPort", "services") != nil ||
		(p.Version != 1 && p.Version != 2) || !ordinaryTCPID.MatchString(p.Namespace) || len(p.Services) < 1 || len(p.Services) > 8 {
		return ordinaryTCPProfile{}, errOrdinaryTCPProfile
	}
	used := map[int]bool{}
	for _, port := range reserved {
		used[port] = true
	}
	take := func(port int) bool {
		if port < 1024 || port > 65535 || used[port] {
			return false
		}
		used[port] = true
		return true
	}
	if !take(p.ControlPort) {
		return ordinaryTCPProfile{}, errOrdinaryTCPProfile
	}
	names, paths := map[string]bool{}, map[string]bool{}
	for _, svc := range p.Services {
		path := svc.Credentials
		if !ordinaryTCPID.MatchString(svc.ID) || names[svc.ID] || !take(svc.RelayPort) || !take(svc.TargetPort) ||
			!filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 || strings.ContainsAny(path, "\x00\r\n") || paths[path] {
			return ordinaryTCPProfile{}, errOrdinaryTCPProfile
		}
		names[svc.ID], paths[path] = true, true
	}
	return p, nil
}

func ordinaryTCPProxyName(namespace, id string) string {
	sum := sha256.Sum256([]byte(namespace + "\x00" + id))
	return "happy-tcp-" + hex.EncodeToString(sum[:10])
}

type ordinaryTCPRun struct {
	cancel context.CancelFunc
	done   chan struct{}
}

type ordinaryTCPSlot struct {
	service     ordinaryTCPService
	view        server.OrdinaryTCPView
	run         *ordinaryTCPRun
	review      *ordinaryTCPReview
	observing   bool
	stopPending bool
}

type ordinaryTCPReview struct {
	result  server.OrdinaryTCPReview
	actor   string
	session string
	expires time.Time
}

type ordinaryTCPManager struct {
	mu      sync.Mutex
	ctx     context.Context
	slots   []*ordinaryTCPSlot
	config  *ordinaryTCPConfig
	launch  func(context.Context, ordinaryTCPService, io.Writer) error
	closed  bool
	observe func(context.Context, int) string
}

func ordinaryTCPRevision() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

func newOrdinaryTCPManager(ctx context.Context, p *ordinaryTCPProfile, launch func(context.Context, ordinaryTCPService, io.Writer) error) (*ordinaryTCPManager, error) {
	m := &ordinaryTCPManager{ctx: ctx, launch: launch}
	for _, service := range p.Services {
		revision, err := ordinaryTCPRevision()
		if err != nil {
			return nil, err
		}
		m.slots = append(m.slots, &ordinaryTCPSlot{
			service: service,
			view: server.OrdinaryTCPView{
				ID: service.ID, Revision: revision, State: "stopped",
				RelayPort: service.RelayPort, TargetPort: service.TargetPort,
			},
		})
	}
	return m, nil
}

func (m *ordinaryTCPManager) Views() []server.OrdinaryTCPView {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := make([]server.OrdinaryTCPView, 0, len(m.slots))
	for i := range m.slots {
		list = append(list, m.slots[i].view)
	}
	return list
}

func (m *ordinaryTCPManager) eligible(ctx context.Context, c server.OrdinaryTCPCommand) *ordinaryTCPSlot {
	if m.closed || m.ctx.Err() != nil || ctx.Err() != nil || c.Actor == "" || c.Session == "" || c.Revision == "" {
		return nil
	}
	for i := range m.slots {
		s := m.slots[i]
		if s.service.ID != c.ID || s.view.Revision != c.Revision || s.observing {
			continue
		}
		if c.Action == "stop" && s.run != nil && s.view.State != "stopping" {
			return s
		}
		if c.Action == "start" && s.run == nil && !s.stopPending && (m.config == nil || !m.config.blocked && m.config.authorityCurrent()) {
			if m.config != nil && !m.config.materialCurrent(s.service) {
				s.review = nil
				if s.view.State != "revoked" {
					s.view.State = "revoked"
					s.view.Revision, _ = ordinaryTCPRevision()
				}
				return nil
			}
			return s
		}
	}
	return nil
}

func (m *ordinaryTCPManager) Review(ctx context.Context, c server.OrdinaryTCPCommand) (server.OrdinaryTCPReview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.eligible(ctx, c)
	if s == nil || c.Plan != "" || c.Confirm {
		return server.OrdinaryTCPReview{}, errOrdinaryTCPConflict
	}
	key, err := ordinaryTCPRevision()
	if err != nil {
		return server.OrdinaryTCPReview{}, errOrdinaryTCPConflict
	}
	p := server.OrdinaryTCPReview{ID: c.ID, Revision: c.Revision, Action: c.Action, Plan: key}
	s.review = &ordinaryTCPReview{result: p, actor: c.Actor, session: c.Session, expires: time.Now().Add(45 * time.Second)}
	return p, nil
}

func (m *ordinaryTCPManager) Change(ctx context.Context, c server.OrdinaryTCPCommand) (server.OrdinaryTCPView, error) {
	m.mu.Lock()
	slot := m.eligible(ctx, c)
	if slot == nil || !c.Confirm || c.Plan == "" || slot.review == nil ||
		slot.review.result != (server.OrdinaryTCPReview{ID: c.ID, Revision: c.Revision, Action: c.Action, Plan: c.Plan}) ||
		slot.review.actor != c.Actor || slot.review.session != c.Session || !time.Now().Before(slot.review.expires) {
		m.mu.Unlock()
		return server.OrdinaryTCPView{}, errOrdinaryTCPConflict
	}
	slot.review = nil
	switch c.Action {
	case "start":
		if slot.run != nil {
			m.mu.Unlock()
			return server.OrdinaryTCPView{}, errOrdinaryTCPConflict
		}
		revision, err := ordinaryTCPRevision()
		if err != nil {
			m.mu.Unlock()
			return server.OrdinaryTCPView{}, errOrdinaryTCPConflict
		}
		worker, cancel := context.WithCancel(m.ctx)
		run := &ordinaryTCPRun{cancel: cancel, done: make(chan struct{})}
		slot.run = run
		slot.view.State, slot.view.Revision = "starting", revision
		out := slot.view
		out.ActionPlan = c.Plan
		go m.run(worker, slot, run)
		m.mu.Unlock()
		return out, nil
	case "stop":
		if slot.run == nil || slot.view.State == "stopping" {
			m.mu.Unlock()
			return server.OrdinaryTCPView{}, errOrdinaryTCPConflict
		}
		revision, err := ordinaryTCPRevision()
		if err != nil {
			m.mu.Unlock()
			return server.OrdinaryTCPView{}, errOrdinaryTCPConflict
		}
		slot.view.State, slot.view.Revision = "stopping", revision
		slot.stopPending = true
		defer func() {
			m.mu.Lock()
			slot.stopPending = false
			m.mu.Unlock()
		}()
		run := slot.run
		run.cancel()
		m.mu.Unlock()
		select {
		case <-run.done:
		case <-ctx.Done():
			return server.OrdinaryTCPView{}, errOrdinaryTCPStop
		}
		m.mu.Lock()
		if m.closed || m.ctx.Err() != nil || ctx.Err() != nil || slot.run != nil || slot.view.State != "stopped" || slot.view.Revision != revision {
			m.mu.Unlock()
			return server.OrdinaryTCPView{}, errOrdinaryTCPStop
		}
		out := slot.view
		out.StoppedFromRevision = c.Revision
		out.ActionPlan = c.Plan
		// A's finite observation cannot block B's controller or status.
		// Reject a replacement start of A until its observation completes.
		slot.observing = true
		m.mu.Unlock()
		if m.observe != nil {
			out.RelayPortObservation = m.observe(ctx, slot.service.RelayPort)
		}
		m.mu.Lock()
		slot.observing = false
		defer m.mu.Unlock()
		if m.closed || m.ctx.Err() != nil || ctx.Err() != nil || slot.view.Revision != revision {
			return server.OrdinaryTCPView{}, errOrdinaryTCPStop
		}
		return out, nil
	default:
		m.mu.Unlock()
		return server.OrdinaryTCPView{}, errOrdinaryTCPConflict
	}
}

func (m *ordinaryTCPManager) run(ctx context.Context, slot *ordinaryTCPSlot, run *ordinaryTCPRun) {
	defer close(run.done)
	defer run.cancel()
	err := m.launch(ctx, slot.service, visitorStartWriter{notify: func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if slot.run == run && slot.view.State == "starting" {
			slot.view.State = "running"
		}
	}})
	m.mu.Lock()
	defer m.mu.Unlock()
	if slot.run != run {
		return
	}
	slot.run = nil
	slot.review = nil
	switch {
	case errors.Is(err, errFRPPeerManagedCanceled) && slot.view.State == "stopping":
		slot.view.State = "stopped"
		return
	case errors.Is(err, errFRPPeerMaterialRevoked):
		slot.view.State = "revoked"
	default:
		slot.view.State = "failed"
	}
	// A natural exit or credential revocation invalidates outstanding reviews.
	slot.view.Revision, _ = ordinaryTCPRevision()
}

func (m *ordinaryTCPManager) close() {
	m.mu.Lock()
	var closeStore func() error
	if !m.closed && m.config != nil {
		closeStore = m.config.close
	}
	m.closed = true
	var wait []chan struct{}
	for i := range m.slots {
		if run := m.slots[i].run; run != nil {
			run.cancel()
			wait = append(wait, run.done)
		}
	}
	m.mu.Unlock()
	for _, done := range wait {
		<-done
	}
	if closeStore != nil {
		_ = closeStore()
	}
}

// This is one bounded TCP observation of the already approved loopback port,
// not a relay management call and not evidence of distant reachability.
func observeOrdinaryTCPRefusal(ctx context.Context, port int) string {
	limit, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()
	d := net.Dialer{Timeout: 80 * time.Millisecond}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for limit.Err() == nil {
		c, err := d.DialContext(limit, "tcp4", address)
		if err == nil {
			_ = c.Close()
		} else if limit.Err() == nil && errors.Is(err, syscall.ECONNREFUSED) {
			return "refused"
		}
		select {
		case <-limit.Done():
			return "unknown"
		case <-tick.C:
		}
	}
	return "unknown"
}

func runOrdinaryTCPChild(ctx context.Context, p ordinaryTCPProfile, svc ordinaryTCPService, binary, digest string, out io.Writer) error {
	args := []string{"--role=connector", "--mode=tcp", "--binary=" + binary, "--sha256=" + digest,
		"--control-ip=127.0.0.1", "--control-port=" + strconv.Itoa(p.ControlPort),
		"--relay-port=" + strconv.Itoa(svc.RelayPort), "--target-port=" + strconv.Itoa(svc.TargetPort),
		"--credentials=" + svc.Credentials}
	return runFRPPeerLifecycle(ctx, args, out, binary, "", ordinaryTCPProxyName(p.Namespace, svc.ID), frpNamedGrants{}, nil, true, "")
}

func configureOrdinaryFRPTCP(ctx context.Context, h *server.Server, data, manifest string, reserved []int) (func(), []int, error) {
	return configureBoundOrdinaryFRPTCP(ctx, h, data, manifest, reserved, nil)
}

func configureBoundOrdinaryFRPTCP(ctx context.Context, h *server.Server, data, manifest string, reserved []int, host *ordinaryHostGrant) (func(), []int, error) {
	read := func() (ordinaryTCPProfile, error) {
		if host != nil {
			current, err := loadOrdinaryHostGrant(data)
			if err != nil || current == nil || *current != *host || current.Profile != manifest {
				return ordinaryTCPProfile{}, errOrdinaryHostGrant
			}
		}
		raw, err := core.ReadFormalContainerProfileInput(manifest)
		if err != nil {
			return ordinaryTCPProfile{}, errOrdinaryTCPProfile
		}
		defer clear(raw)
		if host != nil {
			return host.parseProfile(raw, reserved)
		}
		return parseOrdinaryTCPProfile(raw, reserved)
	}
	p, err := read()
	if err != nil {
		return nil, nil, err
	}
	binary := managedFRPVisitorBinary
	digest := managedFRPPackageDigest(binary)
	if digest == "" || (host != nil && digest != host.BinarySHA) || !trustedFRPVisitorBinary(binary, digest) {
		return nil, nil, errors.New("frp_ordinary_binary_unavailable")
	}
	pinned := host != nil
	m, ports, err := openVerifiedOrdinaryTCPManager(ctx, data, p, pinned, read, func(ctx context.Context, svc ordinaryTCPService, out io.Writer) error {
		if managedFRPPackageDigest(binary) != digest || !trustedFRPVisitorBinary(binary, digest) {
			return errors.New("frp_ordinary_binary_unavailable")
		}
		return runOrdinaryTCPChild(ctx, p, svc, binary, digest, out)
	})
	if err != nil {
		return nil, nil, err
	}
	h.ConfigureOrdinaryFRPTCP(m)
	return m.close, ports, nil
}

func ordinaryTCPMaterialAvailable(svc ordinaryTCPService, verifyPair bool) bool {
	canonical, err := filepath.EvalSymlinks(svc.Credentials)
	if err != nil || canonical != svc.Credentials {
		return false
	}
	materials, err := core.ReadFRPPeerMaterial(svc.Credentials, false)
	defer clearVisitorMaterial(materials)
	return err == nil && (!verifyPair || validateFRPPeerMaterial(frpPeer{role: "connector", mode: "tcp"}, materials, time.Now()) == nil)
}

// Only the root-approved caller may retain other exact pairings after a
// private credential fails. The complete pinned profile and port reservations
// are unchanged. No selected worker is started by loading persisted choices.
func openVerifiedOrdinaryTCPManager(ctx context.Context, data string, p ordinaryTCPProfile, pinned bool, read func() (ordinaryTCPProfile, error), launch func(context.Context, ordinaryTCPService, io.Writer) error) (*ordinaryTCPManager, []int, error) {
	ports := []int{p.ControlPort}
	revoked := map[string]bool{}
	for _, svc := range p.Services {
		if !ordinaryTCPMaterialAvailable(svc, pinned) {
			if !pinned {
				return nil, nil, errOrdinaryTCPProfile
			}
			revoked[svc.Credentials] = true
		}
		ports = append(ports, svc.RelayPort, svc.TargetPort)
	}
	store, saved, err := core.OpenOrdinaryFRPSelectionStore(data)
	if err != nil {
		return nil, nil, err
	}
	accepted := false
	defer func() {
		if !accepted && store != nil {
			_ = store.Close()
		}
	}()
	// Bind to the validated grant set rather than JSON whitespace.
	grants, err := json.Marshal(p)
	if err != nil {
		return nil, nil, err
	}
	digestBytes := sha256.Sum256(grants)
	authority := hex.EncodeToString(digestBytes[:])
	rows, err := ordinaryTCPInitialSelections(p.Services, authority, saved)
	if err != nil {
		return nil, nil, err
	}
	rev, err := ordinaryTCPRevision()
	if err != nil {
		return nil, nil, err
	}
	configuration := &ordinaryTCPConfig{authority: authority, revision: rev, grants: p.Services, rows: rows}
	editable, err := ordinaryTCPEditMode(p.Version, store != nil, saved)
	if err != nil {
		return nil, nil, err
	}
	if store != nil {
		configuration.close = store.Close
	}
	if pinned {
		if !editable {
			return nil, nil, errOrdinaryTCPProfile
		}
		configuration.checkMaterial = func(svc ordinaryTCPService) bool { return ordinaryTCPMaterialAvailable(svc, true) }
	}
	if editable {
		configuration.save = store.Save
		configuration.checkAuthority = func() bool {
			checked, e := read()
			if e != nil {
				return false
			}
			canonical, e := json.Marshal(checked)
			return e == nil && sha256.Sum256(canonical) == digestBytes
		}
	}
	selected := p
	selected.Services = make([]ordinaryTCPService, 0, len(rows))
	for _, row := range rows {
		service, _ := configuration.grant(row.Grant)
		service.ID = row.ID
		selected.Services = append(selected.Services, service)
	}
	m, err := newOrdinaryTCPManager(ctx, &selected, func(ctx context.Context, svc ordinaryTCPService, out io.Writer) error {
		if pinned && !configuration.authorityCurrent() {
			return errOrdinaryHostGrant
		}
		if !configuration.materialCurrent(svc) {
			return errFRPPeerMaterialRevoked
		}
		return launch(ctx, svc, out)
	})
	if err != nil {
		return nil, nil, err
	}
	// Do not publish even stopped selections from a replaced global pin.
	if pinned && !configuration.authorityCurrent() {
		return nil, nil, errOrdinaryHostGrant
	}
	m.observe = observeOrdinaryTCPRefusal
	m.config = configuration
	for i, row := range rows {
		slot := m.slots[i]
		slot.view.Label = row.Label
		if revoked[slot.service.Credentials] {
			slot.view.State = "revoked"
		}
	}
	accepted = true
	return m, ports, nil
}

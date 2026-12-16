//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"happy.local/happy/internal/server"
)

var errOrdinaryConfigConflict = errors.New("frp_ordinary_config_conflict")
var errOrdinaryConfigUnknown = errors.New("frp_ordinary_config_unknown")

type ordinaryTCPSelection struct {
	ID    string `json:"id"`
	Grant string `json:"grant"`
	Label string `json:"label"`
}

func (s *ordinaryTCPSelection) UnmarshalJSON(raw []byte) error {
	type plain ordinaryTCPSelection
	return exactOrdinaryObject(raw, (*plain)(s), "id", "grant", "label")
}

type ordinaryTCPSelectionDisk struct {
	Version   int                    `json:"version"`
	Authority string                 `json:"authority"`
	Rows      []ordinaryTCPSelection `json:"rows"`
}

type ordinaryTCPConfig struct {
	authority      string
	revision       string
	grants         []ordinaryTCPService
	rows           []ordinaryTCPSelection
	review         *ordinaryTCPConfigReview
	save           func([]byte) error
	close          func() error
	blocked        bool
	checkAuthority func() bool
	checkMaterial  func(ordinaryTCPService) bool
}

type ordinaryTCPConfigReview struct {
	wire    server.OrdinaryTCPConfigPlan
	actor   string
	session string
	expires time.Time
}

func validOrdinaryTCPLabel(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= 48 && strings.TrimSpace(s) == s && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) == -1
}

func (c *ordinaryTCPConfig) authorityCurrent() bool {
	return c.checkAuthority == nil || c.checkAuthority()
}

func (c *ordinaryTCPConfig) materialCurrent(service ordinaryTCPService) bool {
	return c.checkMaterial == nil || c.checkMaterial(service)
}

// Version 1 is the original immutable provisioning format. Version 2
// explicitly opts into editing and is rejected by the old version-1 parser.
func ordinaryTCPEditMode(version int, privateStore bool, saved []byte) (bool, error) {
	switch {
	case version == 1 && saved == nil:
		return false, nil
	case version == 2 && privateStore:
		return true, nil
	default:
		return false, errOrdinaryTCPProfile
	}
}

func (c *ordinaryTCPConfig) grant(id string) (ordinaryTCPService, bool) {
	for _, g := range c.grants {
		if g.ID == id {
			return g, true
		}
	}
	return ordinaryTCPService{}, false
}

func (c *ordinaryTCPConfig) checkRows(rows []ordinaryTCPSelection) bool {
	if len(rows) > len(c.grants) {
		return false
	}
	names, used := map[string]bool{}, map[string]bool{}
	for _, row := range rows {
		_, found := c.grant(row.Grant)
		if !ordinaryTCPID.MatchString(row.ID) || !found || names[row.ID] || used[row.Grant] || !validOrdinaryTCPLabel(row.Label) {
			return false
		}
		names[row.ID], used[row.Grant] = true, true
	}
	return true
}

func ordinaryTCPInitialSelections(grants []ordinaryTCPService, authority string, raw []byte) ([]ordinaryTCPSelection, error) {
	rows := make([]ordinaryTCPSelection, 0, len(grants))
	if raw == nil {
		// No registry means exactly the already provisioned roles, stopped and
		// with their original IDs. An explicitly saved empty list differs.
		for _, g := range grants {
			rows = append(rows, ordinaryTCPSelection{ID: g.ID, Grant: g.ID})
		}
		return rows, nil
	}
	var disk ordinaryTCPSelectionDisk
	c := ordinaryTCPConfig{grants: grants}
	if exactOrdinaryObject(raw, &disk, "version", "authority", "rows") != nil ||
		disk.Version != 1 || disk.Authority != authority || !c.checkRows(disk.Rows) {
		return nil, errOrdinaryTCPProfile
	}
	return disk.Rows, nil
}

func (m *ordinaryTCPManager) configViewLocked() server.OrdinaryTCPConfigView {
	c := m.config
	view := server.OrdinaryTCPConfigView{Available: c != nil && c.save != nil}
	if !view.Available {
		return view
	}
	view.Blocked, view.Revision = c.blocked || !c.authorityCurrent(), c.revision
	view.Grants = make([]server.OrdinaryTCPConfigGrant, 0, len(c.grants))
	view.Rows = make([]server.OrdinaryTCPConfigRow, 0, len(c.rows))
	for _, g := range c.grants {
		view.Grants = append(view.Grants, server.OrdinaryTCPConfigGrant{ID: g.ID, RelayPort: g.RelayPort, TargetPort: g.TargetPort})
	}
	for i, r := range c.rows {
		slot := m.slots[i]
		view.Rows = append(view.Rows, server.OrdinaryTCPConfigRow{ID: r.ID, Label: r.Label, Grant: r.Grant, Busy: slot.run != nil || slot.observing || slot.stopPending})
	}
	return view
}

func (m *ordinaryTCPManager) ConfigView() server.OrdinaryTCPConfigView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.configViewLocked()
}

func (m *ordinaryTCPManager) candidateConfig(ctx context.Context, req server.OrdinaryTCPConfigCommand) ([]ordinaryTCPSelection, error) {
	c := m.config
	if c == nil || c.save == nil || c.blocked || !c.authorityCurrent() || m.closed || m.ctx.Err() != nil || ctx.Err() != nil ||
		req.Actor == "" || req.Session == "" || req.Revision != c.revision || !ordinaryTCPID.MatchString(req.ID) || !validOrdinaryTCPLabel(req.Label) {
		return nil, errOrdinaryConfigConflict
	}
	next := append(make([]ordinaryTCPSelection, 0, len(c.rows)+1), c.rows...)
	pos := -1
	for i, row := range next {
		if row.ID == req.ID {
			pos = i
			break
		}
	}
	if pos != -1 && (m.slots[pos].run != nil || m.slots[pos].observing || m.slots[pos].stopPending) {
		return nil, errOrdinaryConfigConflict
	}
	switch req.Action {
	case "add":
		if pos != -1 {
			return nil, errOrdinaryConfigConflict
		}
		next = append(next, ordinaryTCPSelection{ID: req.ID, Grant: req.Grant, Label: req.Label})
	case "edit":
		if pos == -1 {
			return nil, errOrdinaryConfigConflict
		}
		change := ordinaryTCPSelection{ID: req.ID, Grant: req.Grant, Label: req.Label}
		if next[pos] == change {
			return nil, errOrdinaryConfigConflict
		}
		next[pos] = change
	case "remove":
		if pos == -1 || req.Grant != "" || req.Label != "" {
			return nil, errOrdinaryConfigConflict
		}
		next = append(next[:pos], next[pos+1:]...)
	default:
		return nil, errOrdinaryConfigConflict
	}
	if !c.checkRows(next) {
		return nil, errOrdinaryConfigConflict
	}
	return next, nil
}

func (m *ordinaryTCPManager) ReviewConfig(ctx context.Context, req server.OrdinaryTCPConfigCommand) (server.OrdinaryTCPConfigPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.candidateConfig(ctx, req); err != nil || req.Confirm || req.Plan != "" {
		return server.OrdinaryTCPConfigPlan{}, errOrdinaryConfigConflict
	}
	key, err := ordinaryTCPRevision()
	if err != nil {
		return server.OrdinaryTCPConfigPlan{}, errOrdinaryConfigConflict
	}
	plan := server.OrdinaryTCPConfigPlan{ID: req.ID, Grant: req.Grant, Label: req.Label, Action: req.Action, Revision: req.Revision, Plan: key}
	m.config.review = &ordinaryTCPConfigReview{wire: plan, actor: req.Actor, session: req.Session, expires: time.Now().Add(45 * time.Second)}
	return plan, nil
}

func (m *ordinaryTCPManager) ChangeConfig(ctx context.Context, req server.OrdinaryTCPConfigCommand) (server.OrdinaryTCPConfigReceipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	candidate, err := m.candidateConfig(ctx, req)
	if err != nil {
		return server.OrdinaryTCPConfigReceipt{}, err
	}
	c := m.config
	r := c.review
	expected := server.OrdinaryTCPConfigPlan{ID: req.ID, Grant: req.Grant, Label: req.Label, Action: req.Action, Revision: req.Revision, Plan: req.Plan}
	if !req.Confirm || req.Plan == "" || r == nil || r.wire != expected || r.actor != req.Actor || r.session != req.Session || !time.Now().Before(r.expires) {
		return server.OrdinaryTCPConfigReceipt{}, errOrdinaryConfigConflict
	}
	c.review = nil
	rev, err := ordinaryTCPRevision()
	if err != nil {
		return server.OrdinaryTCPConfigReceipt{}, errOrdinaryConfigConflict
	}
	slots := make([]*ordinaryTCPSlot, 0, len(candidate))
	prior := make(map[ordinaryTCPSelection]*ordinaryTCPSlot)
	for i, r := range c.rows {
		prior[r] = m.slots[i]
	}
	for _, r := range candidate {
		if s := prior[r]; s != nil {
			slots = append(slots, s) // Do not relocate an active sibling slot.
			continue
		}
		g, _ := c.grant(r.Grant)
		slotRevision, err := ordinaryTCPRevision()
		if err != nil {
			return server.OrdinaryTCPConfigReceipt{}, errOrdinaryConfigConflict
		}
		g.ID = r.ID
		state := "stopped"
		if !c.materialCurrent(g) {
			state = "revoked"
		}
		slots = append(slots, &ordinaryTCPSlot{service: g, view: server.OrdinaryTCPView{
			ID: r.ID, Label: r.Label, RelayPort: g.RelayPort, TargetPort: g.TargetPort, State: state, Revision: slotRevision,
		}})
	}
	body, err := json.Marshal(ordinaryTCPSelectionDisk{Version: 1, Authority: c.authority, Rows: candidate})
	if err != nil {
		return server.OrdinaryTCPConfigReceipt{}, errOrdinaryConfigConflict
	}
	if err = c.save(body); err != nil {
		// Keep all old slots and make saves/starts unavailable after unknown
		// publication. Existing workers remain observable and stoppable.
		c.blocked = true
		return server.OrdinaryTCPConfigReceipt{}, errOrdinaryConfigUnknown
	}
	c.revision, c.rows, m.slots = rev, candidate, slots
	return server.OrdinaryTCPConfigReceipt{Applied: req.Plan, View: m.configViewLocked()}, nil
}
